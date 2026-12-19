import logging
import threading
import time
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from drishti.core.audit_helper import append_audit_event
from drishti.core.config import Settings, get_settings
from drishti.core.coordination import release_scan_lease, renew_scan_lease
from drishti.core.models import (
    ApiEndpoint, Asset, Dependency, EntityObservation, Finding, Scan, Technology, ThirdParty,
)
from drishti.core.scope_guard import ScopeGuard
from drishti.llm.gateway import LlmGateway
from drishti.stages import (
    s01_discover,
    s02_attribute_env,
    s03_api_inventory,
    s04_tech_cve,
    s05_third_party,
    s06_risk_paths,
    s08_diff,
)
from drishti.services.lookalike_service import sync_lookalike_domains_for_scan
from drishti.services.notification_service import generate_notifications_for_scan
from drishti.services.remediation_service import reconcile_remediations_after_scan
from drishti.services.threat_intel_service import correlate_threat_intelligence
from drishti.stages.context import ScanContext

logger = logging.getLogger(__name__)


class ScanCancelledError(RuntimeError):
    """Raised when a running scan receives a cooperative cancellation signal."""


class ScanTimeoutError(TimeoutError):
    """Raised when a running scan exceeds its configured wall-clock timeout."""


def _check_lifecycle(ctx: ScanContext, stage_name: str) -> None:
    if ctx.cancel_event is not None and ctx.cancel_event.is_set():
        raise ScanCancelledError(f"Scan #{ctx.scan_id} cancelled before stage {stage_name}.")
    if ctx.worker_owner:
        db_cancel = renew_scan_lease(
            ctx.db,
            scan_id=ctx.scan_id,
            owner_id=ctx.worker_owner,
            ttl_sec=ctx.lease_ttl_sec,
        )
        if db_cancel:
            raise ScanCancelledError(f"Scan #{ctx.scan_id} cancelled via database signal before stage {stage_name}.")
    if ctx.deadline_monotonic is not None and time.monotonic() > ctx.deadline_monotonic:
        raise ScanTimeoutError(f"Scan #{ctx.scan_id} exceeded timeout before stage {stage_name}.")


def _retire_findings_for_gone_assets(db: Session, scan_id: int) -> int:
    gone_asset_ids = {
        a.id for a in db.query(Asset).filter(Asset.status == "gone").all()
    }
    if not gone_asset_ids:
        return 0
    stale = (
        db.query(Finding)
        .filter(Finding.status == "active", Finding.asset_id.in_(gone_asset_ids))
        .all()
    )
    for finding in stale:
        finding.status = "gone"
        finding.last_seen_scan = scan_id
    if stale:
        db.commit()
    return len(stale)


def _persist_scan_observations(db: Session, scan_id: int) -> None:
    for entity_type, model in (
        ("asset", Asset), ("technology", Technology), ("api", ApiEndpoint),
        ("finding", Finding), ("dependency", Dependency),
    ):
        for entity in db.query(model).filter(model.status == "active").all():
            exists = (
                db.query(EntityObservation)
                .filter_by(scan_id=scan_id, entity_type=entity_type, entity_id=entity.id)
                .first()
            )
            if exists is not None:
                continue
            snapshot = {
                column.name: getattr(entity, column.name)
                for column in model.__table__.columns
                if column.name not in {"id"}
            }
            db.add(EntityObservation(
                scan_id=scan_id, entity_type=entity_type, entity_id=entity.id,
                snapshot=snapshot,
            ))

    active_tp_ids = {
        d.third_party_id
        for d in db.query(Dependency).filter(Dependency.status == "active").all()
    }
    if active_tp_ids:
        for tp in db.query(ThirdParty).filter(ThirdParty.id.in_(active_tp_ids)).all():
            exists = (
                db.query(EntityObservation)
                .filter_by(scan_id=scan_id, entity_type="third_party", entity_id=tp.id)
                .first()
            )
            if exists is not None:
                continue
            snapshot = {
                column.name: getattr(tp, column.name)
                for column in ThirdParty.__table__.columns
                if column.name not in {"id"}
            }
            db.add(EntityObservation(
                scan_id=scan_id, entity_type="third_party", entity_id=tp.id,
                snapshot=snapshot,
            ))
    db.commit()


def run_full_scan(
    db: Session,
    mode: str = "lab",
    settings: Settings | None = None,
    fixture_extra_forgotten: bool = False,
    *,
    existing_scan_id: int | None = None,
    worker_owner: str | None = None,
    cancel_event: threading.Event | None = None,
    timeout_sec: int | None = None,
) -> Scan:
    cfg = settings or get_settings()
    t0 = time.perf_counter()
    deadline = (time.monotonic() + float(timeout_sec)) if timeout_sec else None

    if existing_scan_id is not None:
        scan = db.get(Scan, existing_scan_id)
        if scan is None:
            raise ValueError(f"Pre-created scan #{existing_scan_id} not found.")
        scan_id = scan.id
        owner = worker_owner or scan.worker_owner
    else:
        scan = Scan(mode=mode, status="running", stats={}, worker_owner=worker_owner)
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id
        owner = worker_owner

    try:
        guard = ScopeGuard(cfg.scope_file, cfg.scope_secret, db)
        llm = LlmGateway(db, cfg, guard)

        ctx = ScanContext(
            scan_id=scan_id,
            mode=mode,
            db=db,
            guard=guard,
            settings=cfg,
            llm=llm,
            fixture_extra_forgotten=fixture_extra_forgotten,
            worker_owner=owner,
            lease_ttl_sec=cfg.scan_lease_ttl_sec,
            cancel_event=cancel_event,
            deadline_monotonic=deadline,
        )

        _check_lifecycle(ctx, "s01_discover")
        ctx.stats["assets_discovered"] = s01_discover.run(ctx)
        _check_lifecycle(ctx, "s02_attribute_env")
        s02_attribute_env.run(ctx)
        _check_lifecycle(ctx, "s03_api_inventory")
        ctx.stats["apis_discovered"] = s03_api_inventory.run(ctx)
        _check_lifecycle(ctx, "s04_tech_cve")
        s04_tech_cve.run(ctx)
        _check_lifecycle(ctx, "s05_third_party")
        ctx.stats["dependencies_discovered"] = s05_third_party.run(ctx)
        _check_lifecycle(ctx, "s06_risk_paths")
        s06_risk_paths.run(ctx)

        _check_lifecycle(ctx, "retire_gone_asset_findings")
        _retire_findings_for_gone_assets(db, scan_id)

        _check_lifecycle(ctx, "persist_observations")
        _persist_scan_observations(db, scan_id)
        _check_lifecycle(ctx, "lookalike_watch")
        ctx.stats["lookalikes_tracked"] = sync_lookalike_domains_for_scan(
            db, scan_id=scan_id, authorized_domains=list(guard.domains), cache_dir=cfg.cache_dir
        )
        _check_lifecycle(ctx, "s08_diff")
        s08_diff.run(ctx)
        ctx.stats["remediation_reconciliation"] = reconcile_remediations_after_scan(db, scan_id)
        try:
            ti_corr = correlate_threat_intelligence(db, settings=cfg, scan_id=scan_id)
            ctx.stats["threat_intel_matches"] = ti_corr["total_active_matches"]
        except Exception as ti_exc:
            logger.warning("Post-scan threat-intel correlation skipped non-fatally: %s", type(ti_exc).__name__)
        ctx.stats["notifications_generated"] = generate_notifications_for_scan(db, scan_id)

        ctx.stats["duration_sec"] = round(time.perf_counter() - t0, 2)
        scan = db.get(Scan, scan_id) or scan
        scan.status = "completed"
        scan.finished_at = datetime.now(timezone.utc)
        scan.stats = ctx.stats
        db.commit()
        db.refresh(scan)
        logger.info("Scan #%s completed in %.2fs", scan_id, ctx.stats["duration_sec"], extra={"scan_id": scan_id})
        return scan
    except ScanCancelledError:
        logger.warning("Scan #%s cancellation confirmed by owning worker %s", scan_id, owner, extra={"scan_id": scan_id})
        try:
            db.rollback()
            cancelled_scan = db.get(Scan, scan_id)
            if cancelled_scan is not None:
                cancelled_scan.status = "cancelled"
                cancelled_scan.finished_at = datetime.now(timezone.utc)
                cancelled_scan.stats = {
                    "error_code": "scan_cancelled",
                    "error": "Scan cancellation confirmed by owning worker.",
                    "cancellation_confirmed": True,
                    "confirmed_by_worker": owner,
                    "duration_sec": round(time.perf_counter() - t0, 2),
                }
                append_audit_event(
                    db,
                    action="scan_cancelled_confirmed",
                    target=f"scan:{scan_id}",
                    technique="operator_control",
                    allowed=True,
                    reason=f"worker={owner or 'local'}; cooperative cancellation confirmed",
                    commit=False,
                )
                db.commit()
        except Exception:
            db.rollback()
        raise
    except ScanTimeoutError:
        logger.warning("Scan #%s timed out after %.2fs", scan_id, time.perf_counter() - t0, extra={"scan_id": scan_id})
        try:
            db.rollback()
            timed_out = db.get(Scan, scan_id)
            if timed_out is not None:
                timed_out.status = "failed"
                timed_out.finished_at = datetime.now(timezone.utc)
                timed_out.stats = {
                    "error_code": "scan_timeout",
                    "error_type": "ScanTimeoutError",
                    "error": "Scan exceeded maximum allowed duration.",
                    "duration_sec": round(time.perf_counter() - t0, 2),
                }
                db.commit()
        except Exception:
            db.rollback()
        raise
    except Exception as exc:
        logger.exception("Scan #%s failed during mode=%s execution", scan_id, mode, extra={"scan_id": scan_id})
        try:
            db.rollback()
            failed_scan = db.get(Scan, scan_id)
            if failed_scan is not None:
                failed_scan.status = "failed"
                failed_scan.finished_at = datetime.now(timezone.utc)
                failed_scan.stats = {
                    "error_code": "scan_execution_failed",
                    "error_type": type(exc).__name__,
                    "error": f"Scan failed ({type(exc).__name__}). Check server logs for details.",
                }
                db.commit()
        except Exception:
            logger.exception("Unable to persist failed status for scan #%s after rollback", scan_id)
            try:
                db.rollback()
            except Exception:
                pass
        raise
    finally:
        if owner:
            try:
                release_scan_lease(db, scan_id=scan_id, owner_id=owner)
            except Exception:
                logger.warning("Failed to release scan lease for scan #%s", scan_id)
