"""Database-backed cross-process coordination for scans and scheduler ownership (v1.1 WP3, WP4, WP7)."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event, is_sqlite_lock_error
from drishti.core.models import Scan, ScanLease, SchedulerLease

ACTIVE_SCAN_SLOT = "active_scan"
DEFAULT_SCHEDULER_LEASE = "global_scheduler"
STALE_LEASE_REASON = "interrupted: worker ownership lease expired before scan completed"


class ScanConflictError(RuntimeError):
    """Raised when a scan is requested while another live scan holds the exclusive reservation."""


def make_worker_id(prefix: str = "worker") -> str:
    host = socket.gethostname()[:32]
    return f"{prefix}:{host}:pid={os.getpid()}:{uuid.uuid4().hex[:8]}"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_sqlite_dt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S.%f")


def _parse_dt(val) -> datetime | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(val).replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _sqlite_db_path(db: Session) -> str | None:
    bind = db.get_bind()
    if bind is None:
        return None
    url = getattr(bind, "url", None)
    if url is None or url.get_backend_name() != "sqlite":
        return None
    db_file = url.database
    if not db_file or db_file == ":memory:":
        return None
    return str(db_file)


def _open_immediate_conn(db_path: str, timeout_sec: float = 30.0) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=timeout_sec, isolation_level=None)
    conn.execute(f"PRAGMA busy_timeout={int(timeout_sec * 1000)};")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def acquire_scan_lease_sqlite(
    db_path: str,
    *,
    mode: str,
    owner_id: str,
    ttl_sec: int = 900,
    now: datetime | None = None,
) -> dict:
    ts = now or _utc_now()
    expires = ts + timedelta(seconds=max(5, int(ttl_sec)))
    ts_str = _fmt_sqlite_dt(ts)
    exp_str = _fmt_sqlite_dt(expires)
    recovered_scan_ids: list[int] = []

    conn = _open_immediate_conn(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT scan_id, owner_id, expires_at FROM scan_leases WHERE slot_name = ?",
            (ACTIVE_SCAN_SLOT,),
        ).fetchone()

        if row is not None:
            lease_scan_id, lease_owner, lease_exp_raw = row
            lease_exp = _parse_dt(lease_exp_raw)
            if lease_exp is not None and lease_exp > ts:
                conn.execute("ROLLBACK")
                raise ScanConflictError(
                    f"Scan #{lease_scan_id} is already running (owned by {lease_owner}, lease expires {lease_exp.isoformat()})."
                )
            if lease_scan_id is not None:
                st_row = conn.execute("SELECT status, stats FROM scans WHERE id = ?", (lease_scan_id,)).fetchone()
                if st_row is not None and st_row[0] == "running":
                    try:
                        stats = json.loads(st_row[1]) if isinstance(st_row[1], str) else dict(st_row[1] or {})
                    except Exception:
                        stats = {}
                    stats["error_code"] = "worker_lease_expired"
                    stats["error"] = STALE_LEASE_REASON
                    stats["interrupted_at"] = ts.isoformat()
                    conn.execute(
                        "UPDATE scans SET status = 'failed', finished_at = ?, stats = ? WHERE id = ?",
                        (ts_str, json.dumps(stats), lease_scan_id),
                    )
                    recovered_scan_ids.append(int(lease_scan_id))
            conn.execute("DELETE FROM scan_leases WHERE slot_name = ?", (ACTIVE_SCAN_SLOT,))

        unleased = conn.execute(
            "SELECT id, worker_owner FROM scans WHERE status = 'running' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if unleased is not None:
            conn.execute("ROLLBACK")
            raise ScanConflictError(f"Scan #{unleased[0]} is already running. Wait for completion or cancel it.")

        cur = conn.execute(
            """
            INSERT INTO scans (mode, status, started_at, stats, worker_owner, cancel_requested, heartbeat_at)
            VALUES (?, 'running', ?, '{}', ?, 0, ?)
            """,
            (mode, ts_str, owner_id, ts_str),
        )
        scan_id = int(cur.lastrowid)
        conn.execute(
            """
            INSERT INTO scan_leases (slot_name, scan_id, owner_id, acquired_at, heartbeat_at, expires_at, cancel_requested)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (ACTIVE_SCAN_SLOT, scan_id, owner_id, ts_str, ts_str, exp_str),
        )
        conn.execute("COMMIT")
        return {
            "scan_id": scan_id,
            "owner_id": owner_id,
            "expires_at": expires.isoformat(),
            "recovered_scan_ids": recovered_scan_ids,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def acquire_scan_lease(
    db: Session,
    *,
    mode: str,
    owner_id: str,
    ttl_sec: int = 900,
    now: datetime | None = None,
) -> dict:
    db_path = _sqlite_db_path(db)
    if db_path is not None:
        result = acquire_scan_lease_sqlite(
            db_path, mode=mode, owner_id=owner_id, ttl_sec=ttl_sec, now=now
        )
        for rec_id in result["recovered_scan_ids"]:
            append_audit_event(
                db,
                action="scan_lease_recovered",
                target=f"scan:{rec_id}",
                technique="internal_recovery",
                allowed=True,
                reason=STALE_LEASE_REASON,
                commit=True,
            )
        if not db.new and not db.dirty and not db.deleted and not db.in_transaction():
            db.expire_all()
        return result

    ts = now or _utc_now()
    expires = ts + timedelta(seconds=max(5, int(ttl_sec)))
    recovered: list[int] = []

    lease = db.get(ScanLease, ACTIVE_SCAN_SLOT)
    if lease is not None:
        exp_dt = _parse_dt(lease.expires_at)
        if exp_dt is not None and exp_dt > ts:
            raise ScanConflictError(
                f"Scan #{lease.scan_id} is already running (owned by {lease.owner_id})."
            )
        if lease.scan_id is not None:
            old_scan = db.get(Scan, lease.scan_id)
            if old_scan is not None and old_scan.status == "running":
                old_scan.status = "failed"
                old_scan.finished_at = ts
                old_scan.stats = {
                    **(old_scan.stats or {}),
                    "error_code": "worker_lease_expired",
                    "error": STALE_LEASE_REASON,
                    "interrupted_at": ts.isoformat(),
                }
                recovered.append(old_scan.id)
        db.delete(lease)
        db.flush()

    running = db.query(Scan).filter(Scan.status == "running").order_by(Scan.id.desc()).first()
    if running is not None:
        raise ScanConflictError(f"Scan #{running.id} is already running. Wait for completion or cancel it.")

    scan = Scan(mode=mode, status="running", started_at=ts, stats={}, worker_owner=owner_id, cancel_requested=False, heartbeat_at=ts)
    db.add(scan)
    db.flush()
    db.add(
        ScanLease(
            slot_name=ACTIVE_SCAN_SLOT,
            scan_id=scan.id,
            owner_id=owner_id,
            acquired_at=ts,
            heartbeat_at=ts,
            expires_at=expires,
            cancel_requested=False,
        )
    )
    for rec_id in recovered:
        append_audit_event(
            db,
            action="scan_lease_recovered",
            target=f"scan:{rec_id}",
            technique="internal_recovery",
            allowed=True,
            reason=STALE_LEASE_REASON,
            commit=False,
        )
    db.commit()
    return {
        "scan_id": scan.id,
        "owner_id": owner_id,
        "expires_at": expires.isoformat(),
        "recovered_scan_ids": recovered,
    }


def renew_scan_lease(
    db: Session,
    *,
    scan_id: int,
    owner_id: str,
    ttl_sec: int = 900,
) -> bool:
    ts = _utc_now()
    expires = ts + timedelta(seconds=max(5, int(ttl_sec)))
    db_path = _sqlite_db_path(db)

    if db_path is not None:
        conn = _open_immediate_conn(db_path, timeout_sec=5.0)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE scan_leases SET heartbeat_at = ?, expires_at = ? WHERE slot_name = ? AND scan_id = ? AND owner_id = ?",
                (_fmt_sqlite_dt(ts), _fmt_sqlite_dt(expires), ACTIVE_SCAN_SLOT, scan_id, owner_id),
            )
            conn.execute(
                "UPDATE scans SET heartbeat_at = ? WHERE id = ? AND worker_owner = ?",
                (_fmt_sqlite_dt(ts), scan_id, owner_id),
            )
            row = conn.execute("SELECT cancel_requested FROM scans WHERE id = ?", (scan_id,)).fetchone()
            lrow = conn.execute(
                "SELECT cancel_requested FROM scan_leases WHERE slot_name = ? AND scan_id = ?",
                (ACTIVE_SCAN_SLOT, scan_id),
            ).fetchone()
            conn.execute("COMMIT")
            return bool((row and row[0]) or (lrow and lrow[0]))
        except sqlite3.OperationalError as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            if not is_sqlite_lock_error(exc):
                raise
        finally:
            conn.close()

    lease = db.get(ScanLease, ACTIVE_SCAN_SLOT)
    if lease is not None and lease.scan_id == scan_id and lease.owner_id == owner_id:
        lease.heartbeat_at = ts
        lease.expires_at = expires
    scan = db.get(Scan, scan_id)
    if scan is not None and scan.worker_owner == owner_id:
        scan.heartbeat_at = ts
    db.flush()
    return bool((scan and scan.cancel_requested) or (lease and lease.scan_id == scan_id and lease.cancel_requested))


def release_scan_lease(db: Session, *, scan_id: int, owner_id: str) -> None:
    db_path = _sqlite_db_path(db)
    if db_path is not None:
        conn = _open_immediate_conn(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "DELETE FROM scan_leases WHERE slot_name = ? AND scan_id = ? AND owner_id = ?",
                (ACTIVE_SCAN_SLOT, scan_id, owner_id),
            )
            conn.execute("COMMIT")
            return
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    lease = db.get(ScanLease, ACTIVE_SCAN_SLOT)
    if lease is not None and lease.scan_id == scan_id and lease.owner_id == owner_id:
        db.delete(lease)
        db.commit()


def signal_scan_cancellation(
    db: Session,
    *,
    scan_id: int,
    actor: str,
    local_event_signaled: bool = False,
) -> dict:
    ts = _utc_now()
    scan = db.get(Scan, scan_id)
    if scan is None:
        return {"found": False}

    lease = db.get(ScanLease, ACTIVE_SCAN_SLOT)
    lease_matches = lease is not None and lease.scan_id == scan_id
    lease_exp = _parse_dt(lease.expires_at) if lease_matches and lease is not None else None
    lease_live = bool(lease_matches and lease_exp is not None and lease_exp > ts)

    if lease_live or local_event_signaled:
        scan.cancel_requested = True
        scan.cancel_requested_at = ts
        scan.cancel_requested_by = actor
        if lease_matches and lease is not None:
            lease.cancel_requested = True
            lease.cancel_requested_by = actor
            lease.cancel_requested_at = ts
        append_audit_event(
            db,
            action="scan_cancel_requested",
            target=f"scan:{scan_id}",
            technique="operator_control",
            allowed=True,
            reason=(
                f"actor={actor}; owner={scan.worker_owner or 'local'}; "
                f"local_signal={local_event_signaled}; awaiting worker confirmation"
            ),
            commit=False,
        )
        db.commit()
        return {
            "found": True,
            "scan_id": scan_id,
            "status": "cancelling",
            "cancellation_requested": True,
            "cancellation_confirmed": False,
            "worker_owner": scan.worker_owner,
            "ownership_state": "active_local" if local_event_signaled else "active_remote",
            "detail": (
                "Cooperative cancellation requested; scan will transition to 'cancelled' "
                "once the owning worker acknowledges at the next stage boundary."
            ),
        }

    scan.status = "failed"
    scan.finished_at = ts
    scan.cancel_requested = True
    scan.cancel_requested_at = ts
    scan.cancel_requested_by = actor
    scan.stats = {
        **(scan.stats or {}),
        "error_code": "worker_ownership_lost",
        "error": (
            "Cancellation could not be confirmed because the owning worker lease expired or was lost; "
            "scan marked failed."
        ),
        "interrupted_at": ts.isoformat(),
    }
    if lease_matches and lease is not None:
        db.delete(lease)
    append_audit_event(
        db,
        action="scan_worker_ownership_lost",
        target=f"scan:{scan_id}",
        technique="internal_recovery",
        allowed=True,
        reason=f"actor={actor}; cancel requested on expired/unowned running scan -> marked failed",
        commit=False,
    )
    db.commit()
    return {
        "found": True,
        "scan_id": scan_id,
        "status": "failed",
        "cancellation_requested": True,
        "cancellation_confirmed": False,
        "worker_owner": scan.worker_owner,
        "ownership_state": "lost",
        "detail": (
            "Owning worker lease was expired or absent; scan marked 'failed' rather than "
            "falsely confirming 'cancelled'."
        ),
    }


def try_acquire_scheduler_lease_sqlite(
    db_path: str,
    *,
    owner_id: str,
    ttl_sec: int = 90,
    lease_name: str = DEFAULT_SCHEDULER_LEASE,
    now: datetime | None = None,
) -> bool:
    ts = now or _utc_now()
    expires = ts + timedelta(seconds=max(5, int(ttl_sec)))
    ts_str = _fmt_sqlite_dt(ts)
    exp_str = _fmt_sqlite_dt(expires)

    conn = _open_immediate_conn(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT owner_id, expires_at FROM scheduler_leases WHERE lease_name = ?",
            (lease_name,),
        ).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO scheduler_leases (lease_name, owner_id, acquired_at, heartbeat_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (lease_name, owner_id, ts_str, ts_str, exp_str),
            )
            conn.execute("COMMIT")
            return True

        cur_owner, cur_exp_raw = row
        cur_exp = _parse_dt(cur_exp_raw)
        if cur_owner == owner_id:
            conn.execute(
                "UPDATE scheduler_leases SET heartbeat_at = ?, expires_at = ? WHERE lease_name = ?",
                (ts_str, exp_str, lease_name),
            )
            conn.execute("COMMIT")
            return True

        if cur_exp is None or cur_exp <= ts:
            conn.execute(
                "UPDATE scheduler_leases SET owner_id = ?, acquired_at = ?, heartbeat_at = ?, expires_at = ? WHERE lease_name = ?",
                (owner_id, ts_str, ts_str, exp_str, lease_name),
            )
            conn.execute("COMMIT")
            return True

        conn.execute("COMMIT")
        return False
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def try_acquire_scheduler_lease(
    db: Session,
    *,
    owner_id: str,
    ttl_sec: int = 90,
    lease_name: str = DEFAULT_SCHEDULER_LEASE,
    now: datetime | None = None,
) -> bool:
    db_path = _sqlite_db_path(db)
    if db_path is not None:
        return try_acquire_scheduler_lease_sqlite(
            db_path, owner_id=owner_id, ttl_sec=ttl_sec, lease_name=lease_name, now=now
        )

    ts = now or _utc_now()
    expires = ts + timedelta(seconds=max(5, int(ttl_sec)))
    row = db.get(SchedulerLease, lease_name)
    if row is None:
        db.add(SchedulerLease(lease_name=lease_name, owner_id=owner_id, acquired_at=ts, heartbeat_at=ts, expires_at=expires))
        db.commit()
        return True
    cur_exp = _parse_dt(row.expires_at)
    if row.owner_id == owner_id or cur_exp is None or cur_exp <= ts:
        if row.owner_id != owner_id:
            row.owner_id = owner_id
            row.acquired_at = ts
        row.heartbeat_at = ts
        row.expires_at = expires
        db.commit()
        return True
    return False


def release_scheduler_lease(
    db: Session,
    *,
    owner_id: str,
    lease_name: str = DEFAULT_SCHEDULER_LEASE,
) -> None:
    db_path = _sqlite_db_path(db)
    if db_path is not None:
        conn = _open_immediate_conn(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "DELETE FROM scheduler_leases WHERE lease_name = ? AND owner_id = ?",
                (lease_name, owner_id),
            )
            conn.execute("COMMIT")
            return
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    row = db.get(SchedulerLease, lease_name)
    if row is not None and row.owner_id == owner_id:
        db.delete(row)
        db.commit()
