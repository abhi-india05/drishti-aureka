"""Single-owner database-leased recurring scan scheduler & scan comparison service (v1.1 WP7)."""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone
from fastapi import HTTPException
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.config import Settings, get_settings
from drishti.core.coordination import (
    ScanConflictError,
    make_worker_id,
    release_scheduler_lease,
    try_acquire_scheduler_lease,
)
from drishti.core.db import get_session_factory
from drishti.core.models import ScanSchedule
from drishti.services.scan_service import start_scan_async, start_scan_sync
from drishti.services.temporal import load_scan_entities, validate_completed_scan

logger = logging.getLogger(__name__)

_SCHEDULER_STOP = threading.Event()
_SCHEDULER_THREAD: threading.Thread | None = None
_SCHEDULER_OWNER_ID: str | None = None


def serialize_schedule(row: ScanSchedule) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "mode": row.mode,
        "interval_minutes": row.interval_minutes,
        "enabled": bool(row.enabled),
        "next_run_at": row.next_run_at.isoformat() if row.next_run_at else None,
        "last_run_at": row.last_run_at.isoformat() if row.last_run_at else None,
        "last_scan_id": row.last_scan_id,
        "updated_by": row.updated_by,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def list_schedules_payload(db: Session) -> list[dict]:
    rows = db.query(ScanSchedule).order_by(ScanSchedule.id.asc()).all()
    return [serialize_schedule(r) for r in rows]


def create_schedule(db: Session, *, name: str, mode: str, interval_minutes: int, enabled: bool = True, actor: str = "admin") -> dict:
    clean_name = name.strip()
    if not clean_name:
        raise HTTPException(status_code=422, detail="Schedule name must not be empty.")
    if db.query(ScanSchedule).filter_by(name=clean_name).first() is not None:
        raise HTTPException(status_code=409, detail=f"Schedule '{clean_name}' already exists.")
    now = datetime.now(timezone.utc)
    row = ScanSchedule(
        name=clean_name, mode=mode, interval_minutes=interval_minutes, enabled=bool(enabled),
        next_run_at=(now + timedelta(minutes=interval_minutes)) if enabled else None,
        updated_by=actor, updated_at=now, created_at=now,
    )
    db.add(row)
    append_audit_event(
        db, action="scan_schedule_created", target=clean_name, technique="operator_control",
        allowed=True, reason=f"actor={actor}; mode={mode}; interval_minutes={interval_minutes}; enabled={enabled}", commit=False,
    )
    db.commit()
    db.refresh(row)
    return serialize_schedule(row)


def update_schedule(db: Session, schedule_id: int, *, mode: str | None = None, interval_minutes: int | None = None, enabled: bool | None = None, actor: str = "admin") -> dict:
    row = db.get(ScanSchedule, schedule_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Schedule #{schedule_id} not found.")
    now = datetime.now(timezone.utc)
    if mode is not None:
        row.mode = mode
    if interval_minutes is not None:
        row.interval_minutes = interval_minutes
    if enabled is not None:
        row.enabled = bool(enabled)
    row.next_run_at = (now + timedelta(minutes=row.interval_minutes)) if row.enabled else None
    row.updated_by = actor
    row.updated_at = now
    append_audit_event(
        db, action="scan_schedule_updated", target=row.name, technique="operator_control",
        allowed=True, reason=f"actor={actor}; mode={row.mode}; interval_minutes={row.interval_minutes}; enabled={row.enabled}", commit=False,
    )
    db.commit()
    db.refresh(row)
    return serialize_schedule(row)


def delete_schedule(db: Session, schedule_id: int, *, actor: str = "admin") -> dict:
    row = db.get(ScanSchedule, schedule_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Schedule #{schedule_id} not found.")
    name = row.name
    db.delete(row)
    append_audit_event(
        db, action="scan_schedule_deleted", target=name, technique="operator_control",
        allowed=True, reason=f"actor={actor}; schedule_id={schedule_id}", commit=False,
    )
    db.commit()
    return {"deleted": True, "id": schedule_id, "name": name}


def trigger_schedule_now(db: Session, schedule_id: int, *, settings: Settings, wait: bool = False, actor: str = "admin") -> dict:
    row = db.get(ScanSchedule, schedule_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Schedule #{schedule_id} not found.")
    now = datetime.now(timezone.utc)
    if wait:
        res = start_scan_sync(db, mode=row.mode, fixture_extra_forgotten=False, settings=settings)
    else:
        res = start_scan_async(db, mode=row.mode, fixture_extra_forgotten=False, settings=settings)
    row.last_run_at = now
    row.last_scan_id = int(res["scan_id"])
    row.next_run_at = (now + timedelta(minutes=row.interval_minutes)) if row.enabled else None
    row.updated_by = actor
    row.updated_at = now
    db.commit()
    return {"schedule": serialize_schedule(row), "scan": res}


def run_due_schedules_once(db: Session, settings: Settings, *, owner_id: str | None = None, sync_mode: bool = False) -> list[int]:
    worker = owner_id or make_worker_id("scheduler")
    if not try_acquire_scheduler_lease(db, owner_id=worker, ttl_sec=settings.scheduler_lease_ttl_sec):
        logger.debug("Scheduler tick skipped: lease held by another process (caller=%s).", worker)
        return []
    now = datetime.now(timezone.utc)
    triggered: list[int] = []
    rows = db.query(ScanSchedule).filter(ScanSchedule.enabled.is_(True)).order_by(ScanSchedule.next_run_at.asc()).all()
    for row in rows:
        due = row.next_run_at
        if due is None:
            continue
        if due.tzinfo is None:
            due = due.replace(tzinfo=timezone.utc)
        if due <= now:
            try:
                if sync_mode:
                    res = start_scan_sync(db, mode=row.mode, fixture_extra_forgotten=False, settings=settings)
                else:
                    res = start_scan_async(db, mode=row.mode, fixture_extra_forgotten=False, settings=settings)
                row.last_run_at = now
                row.last_scan_id = int(res["scan_id"])
                row.next_run_at = now + timedelta(minutes=row.interval_minutes)
                db.commit()
                triggered.append(int(res["scan_id"]))
                break
            except ScanConflictError:
                logger.info("Skipping scheduled scan '%s' because another scan is active.", row.name)
                break
    return triggered


def start_background_scheduler(settings: Settings | None = None) -> None:
    global _SCHEDULER_THREAD, _SCHEDULER_OWNER_ID
    if _SCHEDULER_THREAD is not None and _SCHEDULER_THREAD.is_alive():
        return
    _SCHEDULER_STOP.clear()
    owner_id = make_worker_id("scheduler")
    _SCHEDULER_OWNER_ID = owner_id

    def _loop():
        while not _SCHEDULER_STOP.is_set():
            cfg = settings or get_settings()
            if cfg.scheduler_enabled:
                try:
                    factory = get_session_factory(cfg.db_url)
                    with factory() as db:
                        run_due_schedules_once(db, cfg, owner_id=owner_id)
                        run_due_threat_feeds_once(db, cfg, owner_id=owner_id)
                except Exception as exc:
                    logger.warning("Scheduler tick failed: %s", type(exc).__name__)
            _SCHEDULER_STOP.wait(timeout=max(5, int(cfg.scheduler_poll_sec)))
        try:
            cfg = settings or get_settings()
            factory = get_session_factory(cfg.db_url)
            with factory() as db:
                release_scheduler_lease(db, owner_id=owner_id)
        except Exception:
            pass

    _SCHEDULER_THREAD = threading.Thread(target=_loop, name="drishti-scheduler", daemon=True)
    _SCHEDULER_THREAD.start()


def stop_background_scheduler() -> None:
    _SCHEDULER_STOP.set()


def compare_scans_payload(db: Session, *, scan_a_id: int, scan_b_id: int) -> dict:
    if scan_a_id <= 0 or scan_b_id <= 0:
        raise HTTPException(status_code=422, detail="Scan IDs must be positive integers.")
    scan_a = validate_completed_scan(db, scan_a_id)
    scan_b = validate_completed_scan(db, scan_b_id)
    assert scan_a is not None and scan_b is not None

    ent_a = load_scan_entities(db, scan_a.id)
    ent_b = load_scan_entities(db, scan_b.id)

    fqdns_a = {a.fqdn: a for a in ent_a["assets"]}
    fqdns_b = {a.fqdn: a for a in ent_b["assets"]}
    assets_added = sorted(set(fqdns_b) - set(fqdns_a))
    assets_removed = sorted(set(fqdns_a) - set(fqdns_b))

    apis_a = {(x.api_type, x.base_url): x for x in ent_a["apis"]}
    apis_b = {(x.api_type, x.base_url): x for x in ent_b["apis"]}
    apis_added = [f"{k[0]} {k[1]}" for k in sorted(set(apis_b) - set(apis_a))]
    apis_removed = [f"{k[0]} {k[1]}" for k in sorted(set(apis_a) - set(apis_b))]

    asset_fqdn_a = {a.id: a.fqdn for a in ent_a["assets"]}
    asset_fqdn_b = {a.id: a.fqdn for a in ent_b["assets"]}
    tech_a = {(asset_fqdn_a.get(t.asset_id, ""), t.product): t.version for t in ent_a["technologies"]}
    tech_b = {(asset_fqdn_b.get(t.asset_id, ""), t.product): t.version for t in ent_b["technologies"]}
    tech_changes = [
        {"asset": k[0], "product": k[1], "old_version": tech_a[k], "new_version": tech_b[k]}
        for k in sorted(set(tech_a) & set(tech_b))
        if tech_a[k] != tech_b[k]
    ]

    act_a = [f for f in ent_a["findings"] if f.verdict in ("Applicable", "Likely")]
    act_b = [f for f in ent_b["findings"] if f.verdict in ("Applicable", "Likely")]
    risk_a = round(sum(float(f.risk_score or 0.0) for f in act_a), 1)
    risk_b = round(sum(float(f.risk_score or 0.0) for f in act_b), 1)

    fkeys_a = {f.title for f in act_a}
    fkeys_b = {f.title for f in act_b}

    tp_a = {t.name: float(t.risk_score or 0.0) for t in ent_a["third_parties"]}
    tp_b = {t.name: float(t.risk_score or 0.0) for t in ent_b["third_parties"]}
    vendor_deltas = [
        {"vendor": name, "risk_a": tp_a.get(name), "risk_b": tp_b.get(name), "delta": round(tp_b.get(name, 0.0) - tp_a.get(name, 0.0), 1)}
        for name in sorted(set(tp_a) | set(tp_b))
        if tp_a.get(name) != tp_b.get(name)
    ]

    return {
        "scan_a": {"id": scan_a.id, "mode": scan_a.mode, "finished_at": scan_a.finished_at.isoformat() if scan_a.finished_at else None, "total_risk": risk_a, "assets": len(fqdns_a), "actionable_findings": len(act_a)},
        "scan_b": {"id": scan_b.id, "mode": scan_b.mode, "finished_at": scan_b.finished_at.isoformat() if scan_b.finished_at else None, "total_risk": risk_b, "assets": len(fqdns_b), "actionable_findings": len(act_b)},
        "risk_delta": round(risk_b - risk_a, 1),
        "assets_added": assets_added,
        "assets_removed": assets_removed,
        "technology_changes": tech_changes,
        "apis_added": apis_added,
        "apis_removed": apis_removed,
        "findings_added": sorted(fkeys_b - fkeys_a),
        "findings_resolved": sorted(fkeys_a - fkeys_b),
        "vendor_risk_changes": vendor_deltas,
    }

def run_due_threat_feeds_once(
    db: Session,
    settings: Settings,
    *,
    owner_id: str | None = None,
) -> list[str]:
    """Syncs due enabled Threat Intelligence feeds ONLY under the v1.1 single-owner SchedulerLease."""
    from drishti.services.threat_intel_ingestion import ensure_default_feed_sources, sync_feed_source
    from drishti.services.threat_intel_service import correlate_threat_intelligence

    worker = owner_id or make_worker_id("scheduler")
    if not try_acquire_scheduler_lease(db, owner_id=worker, ttl_sec=settings.scheduler_lease_ttl_sec):
        return []

    now = datetime.now(timezone.utc)
    synced: list[str] = []
    sources = ensure_default_feed_sources(db, settings)
    for src in sources:
        if not src.enabled:
            continue
        last_try = src.last_attempt_at
        if last_try is not None:
            if last_try.tzinfo is None:
                last_try = last_try.replace(tzinfo=timezone.utc)
            if (now - last_try) < timedelta(minutes=max(15, int(src.sync_interval_minutes or 360))):
                continue
        sync_feed_source(db, src.source_key, settings=settings, trigger_mode="scheduled", actor=f"scheduler:{worker}")
        synced.append(src.source_key)

    if synced:
        try:
            correlate_threat_intelligence(db, settings=settings)
        except Exception as exc:
            logger.warning("Scheduled threat-intel correlation failed non-fatally: %s", type(exc).__name__)
    return synced
