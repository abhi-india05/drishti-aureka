"""Single-flight scan lifecycle, background execution, cancellation, and query service (Phase E)."""

from __future__ import annotations

import logging
import sys
import threading
from fastapi import HTTPException
from sqlalchemy import distinct
from sqlalchemy.orm import Session, sessionmaker

from drishti.core.audit_helper import append_audit_event
from drishti.core.config import Settings
from drishti.core.models import EntityObservation, Scan
from drishti.stages.orchestrator import (
    ScanCancelledError,
    ScanTimeoutError,
    run_full_scan as _orchestrator_run_full_scan,
)

logger = logging.getLogger(__name__)

_SCAN_LOCK = threading.Lock()
_ACTIVE_SCAN_ID: int | None = None
_CANCEL_EVENTS: dict[int, threading.Event] = {}


class ScanConflictError(RuntimeError):
    """Raised when a scan is requested while another scan is already running."""


def _resolve_run_full_scan():
    """Honours patch.object(drishti.main, 'run_full_scan', ...) in existing contract tests."""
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
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "finished_at": s.finished_at.isoformat() if s.finished_at else None,
        "has_observations": has_obs,
        "stats": s.stats,
    }


def list_scans_payload(
    db: Session,
    *,
    status: str | None = None,
    order: str = "desc",
) -> list[dict]:
    """Lists scans with constant query count (2 queries total — fixes TD-07 N+1 lookup)."""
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


def _assert_no_running_scan_in_db(db: Session) -> None:
    running = db.query(Scan).filter(Scan.status == "running").order_by(Scan.id.desc()).first()
    if running is not None:
        raise ScanConflictError(f"Scan #{running.id} is already running. Wait for completion or cancel it.")


def start_scan_sync(
    db: Session,
    *,
    mode: str,
    fixture_extra_forgotten: bool,
    settings: Settings,
) -> dict:
    """Executes a scan synchronously under the single-flight lock (backward-compatible default)."""
    global _ACTIVE_SCAN_ID
    if not _SCAN_LOCK.acquire(blocking=False):
        raise ScanConflictError(
            f"Another scan (#{_ACTIVE_SCAN_ID}) is currently running."
            if _ACTIVE_SCAN_ID
            else "Another scan is currently running."
        )
    try:
        _assert_no_running_scan_in_db(db)
        runner, is_patched = _resolve_run_full_scan()
        if is_patched:
            scan = runner(db, mode=mode, fixture_extra_forgotten=fixture_extra_forgotten)
        else:
            scan = runner(
                db,
                mode=mode,
                settings=settings,
                fixture_extra_forgotten=fixture_extra_forgotten,
                timeout_sec=settings.scan_timeout_sec,
            )
        return {"scan_id": scan.id, "mode": scan.mode, "status": scan.status, "stats": scan.stats}
    finally:
        _ACTIVE_SCAN_ID = None
        _SCAN_LOCK.release()


def start_scan_async(
    db: Session,
    *,
    mode: str,
    fixture_extra_forgotten: bool,
    settings: Settings,
) -> dict:
    """Starts a scan asynchronously on a dedicated background worker thread (returns immediately for 202)."""
    global _ACTIVE_SCAN_ID
    if not _SCAN_LOCK.acquire(blocking=False):
        raise ScanConflictError(
            f"Another scan (#{_ACTIVE_SCAN_ID}) is currently running."
            if _ACTIVE_SCAN_ID
            else "Another scan is currently running."
        )

    try:
        _assert_no_running_scan_in_db(db)
        scan = Scan(mode=mode, status="running", stats={})
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id
        _ACTIVE_SCAN_ID = scan_id
        cancel_ev = threading.Event()
        _CANCEL_EVENTS[scan_id] = cancel_ev

        bind = db.get_bind()
        worker_factory = sessionmaker(bind=bind, autoflush=False, autocommit=False)
        runner, is_patched = _resolve_run_full_scan()

        def _worker():
            global _ACTIVE_SCAN_ID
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
                            cancel_event=cancel_ev,
                            timeout_sec=settings.scan_timeout_sec,
                        )
            except (ScanCancelledError, ScanTimeoutError):
                pass
            except Exception:
                logger.exception("Background scan #%s terminated with error", scan_id, extra={"scan_id": scan_id})
            finally:
                _CANCEL_EVENTS.pop(scan_id, None)
                _ACTIVE_SCAN_ID = None
                _SCAN_LOCK.release()

        thread = threading.Thread(target=_worker, name=f"drishti-scan-{scan_id}", daemon=True)
        thread.start()
        return {"scan_id": scan_id, "mode": scan.mode, "status": "running", "stats": {}}
    except Exception:
        _ACTIVE_SCAN_ID = None
        _SCAN_LOCK.release()
        raise


def request_scan_cancellation(db: Session, scan_id: int, *, actor: str = "admin") -> dict:
    if scan_id <= 0:
        raise HTTPException(status_code=422, detail="Scan ID must be a positive integer.")
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    if scan.status != "running":
        raise HTTPException(
            status_code=409,
            detail=f"Scan #{scan_id} has status '{scan.status}' and cannot be cancelled.",
        )

    ev = _CANCEL_EVENTS.get(scan_id)
    if ev is not None:
        ev.set()
        append_audit_event(
            db,
            action="scan_cancel_requested",
            target=f"scan:{scan_id}",
            technique="operator_control",
            allowed=True,
            reason=f"actor={actor}; cooperative cancellation signaled",
            commit=True,
        )
        return {"scan_id": scan_id, "status": "cancelling"}

    # No in-process worker owns this running row (e.g., stale row from another process)
    scan.status = "cancelled"
    scan.stats = {**(scan.stats or {}), "error_code": "scan_cancelled", "error": "Scan cancelled by operator."}
    append_audit_event(
        db,
        action="scan_cancelled",
        target=f"scan:{scan_id}",
        technique="operator_control",
        allowed=True,
        reason=f"actor={actor}; marked cancelled directly",
        commit=False,
    )
    db.commit()
    return {"scan_id": scan_id, "status": "cancelled"}
