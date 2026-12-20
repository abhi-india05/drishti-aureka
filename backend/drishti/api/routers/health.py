from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.core.config import Settings
from drishti.core.migrations import MIGRATIONS
from drishti.core.models import Notification, Scan, ScanSchedule, SchedulerLease
from drishti.core.scope_guard import verify_audit_chain
from drishti.services.integration_service import ensure_default_connectors, serialize_connector
from drishti.services.threat_intel_ingestion import ensure_default_feed_sources, serialize_feed_source

router = APIRouter(tags=["health"])


@router.get("/health")
def health():
    return {"status": "ok", "service": "drishti-api"}


@router.get("/health/live")
def health_live():
    return {"status": "alive", "service": "drishti-api"}


@router.get("/health/ready")
def health_ready(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1")).scalar_one()
        journal_mode = str(db.execute(text("PRAGMA journal_mode")).scalar_one()).lower()
        fk_enabled = int(db.execute(text("PRAGMA foreign_keys")).scalar_one())
        mig_ver = db.execute(text("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")).scalar_one()
        expected_ver = MIGRATIONS[-1].version
        ready = (fk_enabled == 1) and (int(mig_ver) == expected_ver)
        return JSONResponse(
            status_code=200 if ready else 503,
            content={"status": "ready" if ready else "degraded", "service": "drishti-api", "database": {"connected": True, "journal_mode": journal_mode, "foreign_keys": fk_enabled == 1, "schema_version": int(mig_ver), "expected_schema_version": expected_ver}},
        )
    except Exception:
        return JSONResponse(status_code=503, content={"status": "unavailable", "service": "drishti-api", "database": {"connected": False}})


@router.get("/operations/health")
def operations_health(db: Session = Depends(get_db), cfg: Settings = Depends(get_request_settings), _principal: AuthenticatedPrincipal = require_role("viewer")):
    journal_mode = str(db.execute(text("PRAGMA journal_mode")).scalar_one()).lower()
    fk_enabled = int(db.execute(text("PRAGMA foreign_keys")).scalar_one()) == 1
    schema_ver = int(db.execute(text("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")).scalar_one())
    last_ok = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).first()
    last_fail = db.query(Scan).filter(Scan.status == "failed").order_by(Scan.id.desc()).first()
    sched_lease = db.get(SchedulerLease, "global_scheduler")
    active_schedules = db.query(ScanSchedule).filter(ScanSchedule.enabled.is_(True)).count()
    feeds = [serialize_feed_source(s, stale_hours=cfg.threat_intel_stale_hours) for s in ensure_default_feed_sources(db, cfg)]
    connectors = [serialize_connector(c) for c in ensure_default_connectors(db)]
    unread_alerts = db.query(Notification).filter(Notification.is_read.is_(False)).count()
    failed_alerts = db.query(Notification).filter(Notification.delivery_status == "failed").count()
    return {
        "database": {"journal_mode": journal_mode, "foreign_keys": fk_enabled, "schema_version": schema_ver, "expected_schema_version": MIGRATIONS[-1].version, "coordination_scope": "single_node_sqlite"},
        "scheduler": {"enabled": bool(cfg.scheduler_enabled), "active_schedules": active_schedules, "lease_owner": sched_lease.owner_id if sched_lease else None, "lease_expires_at": sched_lease.expires_at.isoformat() if sched_lease and sched_lease.expires_at else None},
        "scans": {
            "last_successful": {"id": last_ok.id, "mode": last_ok.mode, "finished_at": last_ok.finished_at.isoformat() if last_ok.finished_at else None} if last_ok else None,
            "last_failed": {"id": last_fail.id, "mode": last_fail.mode, "finished_at": last_fail.finished_at.isoformat() if last_fail.finished_at else None, "error": (last_fail.stats or {}).get("error")} if last_fail else None,
        },
        "alerts": {"pending_unread": unread_alerts, "failed_deliveries": failed_alerts},
        "feeds": {"total": len(feeds), "healthy": sum(1 for f in feeds if f["status"] == "healthy"), "errors": sum(1 for f in feeds if f["status"] == "error"), "items": feeds},
        "integrations": {"total": len(connectors), "test_receiver_active": sum(1 for c in connectors if c["status"] == "test_receiver_active"), "unconfigured_external": sum(1 for c in connectors if c["status"] == "unconfigured_external"), "items": connectors},
        "audit_chain": verify_audit_chain(db),
    }


@router.get("/auth/me")
def get_auth_me(
    cfg: Settings = Depends(get_request_settings),
    principal: AuthenticatedPrincipal = require_role("viewer"),
):
    """Returns safe identity, role, and deployment authentication mode (never exposes keys/secrets)."""
    from drishti.api.auth import ROLE_RANK
    rank = ROLE_RANK.get(principal.role, 1)
    return {
        "principal": principal.principal,
        "role": principal.role,
        "authenticated": principal.authenticated,
        "auth_enabled": cfg.effective_auth_enabled,
        "is_remote": cfg.is_remote,
        "deployment_mode": cfg.deployment_mode,
        "permissions": {
            "can_read": rank >= ROLE_RANK["viewer"],
            "can_submit_feedback": rank >= ROLE_RANK["analyst"],
            "can_ingest_sbom": rank >= ROLE_RANK["analyst"],
            "can_review_threat_matches": rank >= ROLE_RANK["analyst"],
            "can_approve_feedback": rank >= ROLE_RANK["lead_analyst"],
            "can_retrain_models": rank >= ROLE_RANK["lead_analyst"],
            "can_run_scans": rank >= ROLE_RANK["admin"],
            "can_manage_feeds": rank >= ROLE_RANK["admin"],
            "can_view_audit": rank >= ROLE_RANK["admin"],
            "can_manage_schedules": rank >= ROLE_RANK["admin"],
        },
    }
