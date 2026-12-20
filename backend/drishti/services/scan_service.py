"""Cross-process scan reservation, background execution, cancellation, and query service (v1.1 WP3 & WP4)."""

from __future__ import annotations

import logging
import sys
import threading
from fastapi import HTTPException
from sqlalchemy import distinct
from sqlalchemy.orm import Session, sessionmaker

from drishti.core.config import Settings
from drishti.core.coordination import (
    ScanConflictError,
    acquire_scan_lease,
    make_worker_id,
    release_scan_lease,
    signal_scan_cancellation,
)
from drishti.core.models import EntityObservation, Scan
from drishti.stages.orchestrator import (
    ScanCancelledError,
    ScanTimeoutError,
    _stage_plan_for_mode,
    run_full_scan as _orchestrator_run_full_scan,
)

logger = logging.getLogger(__name__)

_LOCAL_EVENTS_LOCK = threading.Lock()
_CANCEL_EVENTS: dict[int, threading.Event] = {}


def _resolve_run_full_scan():
    main_mod = sys.modules.get("drishti.main")
    if main_mod is not None:
        override = getattr(main_mod, "run_full_scan", None)
        if callable(override) and override is not _orchestrator_run_full_scan:
            return override, True
    return _orchestrator_run_full_scan, False


def _serialize_scan_row(s: Scan, has_obs: bool) -> dict:
    return {
        "id": s.id,
        "mode": s.mode,
        "status": s.status,
        "worker_owner": s.worker_owner,
        "cancel_requested": bool(s.cancel_requested),
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "finished_at": s.finished_at.isoformat() if s.finished_at else None,
        "heartbeat_at": s.heartbeat_at.isoformat() if s.heartbeat_at else None,
        "has_observations": has_obs,
        "stats": s.stats,
    }


def list_scans_payload(db: Session, *, status: str | None = None, order: str = "desc") -> list[dict]:
    q = db.query(Scan)
    if status:
        q = q.filter(Scan.status == status.strip().lower())
    q = q.order_by(Scan.id.asc() if order == "asc" else Scan.id.desc())
    scans = q.all()
    if not scans:
        return []
    scan_ids = [s.id for s in scans]
    obs_scan_ids = {
        row[0]
        for row in db.query(distinct(EntityObservation.scan_id))
        .filter(EntityObservation.scan_id.in_(scan_ids))
        .all()
    }
    return [_serialize_scan_row(s, s.id in obs_scan_ids) for s in scans]


def get_scan_payload(db: Session, scan_id: int) -> dict:
    if scan_id <= 0:
        raise HTTPException(status_code=422, detail="Scan ID must be a positive integer.")
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    has_obs = db.query(EntityObservation.id).filter_by(scan_id=scan.id).first() is not None
    return _serialize_scan_row(scan, has_obs)


def get_scan_progress_payload(db: Session, scan_id: int) -> dict:
    """Returns real persisted per-stage scan progress (or honest legacy limitation for older scans)."""
    if scan_id <= 0:
        raise HTTPException(status_code=422, detail='Scan ID must be a positive integer.')
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f'Scan #{scan_id} not found.')
    stats = scan.stats or {}
    prog = stats.get('progress')
    effective_status = 'cancelling' if (scan.status == 'running' and scan.cancel_requested) else scan.status
    if isinstance(prog, dict) and isinstance(prog.get('stages'), list):
        return {
            **prog,
            'scan_id': scan.id,
            'mode': scan.mode,
            'scan_status': effective_status,
            'cancel_requested': bool(scan.cancel_requested),
            'started_at': scan.started_at.isoformat() if scan.started_at else None,
            'finished_at': scan.finished_at.isoformat() if scan.finished_at else None,
            'heartbeat_at': scan.heartbeat_at.isoformat() if scan.heartbeat_at else None,
            'input_context': stats.get('input_context') or prog.get('input_context') or {},
        }
    # Honest fallback for legacy scans recorded before stage-level progress was enabled
    planned = _stage_plan_for_mode(scan.mode)
    return {
        'scan_id': scan.id,
        'mode': scan.mode,
        'stage_visibility': 'legacy_summary_only',
        'scan_status': effective_status,
        'cancel_requested': bool(scan.cancel_requested),
        'current_stage': None,
        'total_stages': len(planned),
        'completed_stages': len(planned) if scan.status == 'completed' else 0,
        'progress_percentage': 100 if scan.status == 'completed' else None,
        'stages': [],
        'started_at': scan.started_at.isoformat() if scan.started_at else None,
        'finished_at': scan.finished_at.isoformat() if scan.finished_at else None,
        'heartbeat_at': scan.heartbeat_at.isoformat() if scan.heartbeat_at else None,
        'last_progress_update': (scan.finished_at or scan.heartbeat_at or scan.started_at).isoformat() if (scan.finished_at or scan.heartbeat_at or scan.started_at) else None,
        'error_details': stats.get('error'),
        'input_context': stats.get('input_context') or {},
        'limitation_note': 'Stage-level execution timeline was not recorded for this earlier scan; summary metrics are preserved.',
    }


def start_scan_sync(db: Session, *, mode: str, fixture_extra_forgotten: bool, settings: Settings, input_context: dict | None = None) -> dict:
    runner, is_patched = _resolve_run_full_scan()
    if is_patched:
        scan = runner(db, mode=mode, fixture_extra_forgotten=fixture_extra_forgotten)
        return {"scan_id": scan.id, "mode": scan.mode, "status": scan.status, "stats": scan.stats}

    owner_id = make_worker_id("sync")
    lease = acquire_scan_lease(db, mode=mode, owner_id=owner_id, ttl_sec=settings.scan_lease_ttl_sec)
    scan_id = int(lease["scan_id"])
    cancel_ev = threading.Event()
    with _LOCAL_EVENTS_LOCK:
        _CANCEL_EVENTS[scan_id] = cancel_ev
    try:
        scan = runner(
            db,
            mode=mode,
            settings=settings,
            fixture_extra_forgotten=fixture_extra_forgotten,
            existing_scan_id=scan_id,
            worker_owner=owner_id,
            cancel_event=cancel_ev,
            timeout_sec=settings.scan_timeout_sec,
            input_context=input_context,
        )
        return {"scan_id": scan.id, "mode": scan.mode, "status": scan.status, "stats": scan.stats}
    finally:
        with _LOCAL_EVENTS_LOCK:
            _CANCEL_EVENTS.pop(scan_id, None)
        release_scan_lease(db, scan_id=scan_id, owner_id=owner_id)


def start_scan_async(db: Session, *, mode: str, fixture_extra_forgotten: bool, settings: Settings, input_context: dict | None = None) -> dict:
    owner_id = make_worker_id("async")
    lease = acquire_scan_lease(db, mode=mode, owner_id=owner_id, ttl_sec=settings.scan_lease_ttl_sec)
    scan_id = int(lease["scan_id"])
    cancel_ev = threading.Event()
    with _LOCAL_EVENTS_LOCK:
        _CANCEL_EVENTS[scan_id] = cancel_ev

    bind = db.get_bind()
    worker_factory = sessionmaker(bind=bind, autoflush=False, autocommit=False)
    runner, is_patched = _resolve_run_full_scan()

    def _worker():
        try:
            with worker_factory() as worker_db:
                if is_patched:
                    runner(worker_db, mode=mode, fixture_extra_forgotten=fixture_extra_forgotten)
                else:
                    runner(
                        worker_db,
                        mode=mode,
                        settings=settings,
                        fixture_extra_forgotten=fixture_extra_forgotten,
                        existing_scan_id=scan_id,
                        worker_owner=owner_id,
                        cancel_event=cancel_ev,
                        timeout_sec=settings.scan_timeout_sec,
                        input_context=input_context,
                    )
        except (ScanCancelledError, ScanTimeoutError):
            pass
        except Exception:
            logger.exception("Background scan #%s terminated with error", scan_id, extra={"scan_id": scan_id})
        finally:
            with _LOCAL_EVENTS_LOCK:
                _CANCEL_EVENTS.pop(scan_id, None)
            try:
                with worker_factory() as cleanup_db:
                    release_scan_lease(cleanup_db, scan_id=scan_id, owner_id=owner_id)
            except Exception:
                logger.warning("Cleanup lease release failed for scan #%s", scan_id)

    try:
        thread = threading.Thread(target=_worker, name=f"drishti-scan-{scan_id}", daemon=True)
        thread.start()
    except Exception:
        with _LOCAL_EVENTS_LOCK:
            _CANCEL_EVENTS.pop(scan_id, None)
        release_scan_lease(db, scan_id=scan_id, owner_id=owner_id)
        raise

    return {"scan_id": scan_id, "mode": mode, "status": "running", "worker_owner": owner_id, "stats": {}}


def request_scan_cancellation(db: Session, scan_id: int, *, actor: str = "admin") -> dict:
    if scan_id <= 0:
        raise HTTPException(status_code=422, detail="Scan ID must be a positive integer.")
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    if scan.status != "running":
        raise HTTPException(status_code=409, detail=f"Scan #{scan_id} has status '{scan.status}' and cannot be cancelled.")

    local_signaled = False
    with _LOCAL_EVENTS_LOCK:
        ev = _CANCEL_EVENTS.get(scan_id)
        if ev is not None:
            ev.set()
            local_signaled = True

    res = signal_scan_cancellation(db, scan_id=scan_id, actor=actor, local_event_signaled=local_signaled)
    if not res.get("found"):
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    res.pop("found", None)
    return res
