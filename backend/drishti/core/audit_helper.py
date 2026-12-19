"""Serialized, tamper-evident SHA-256 hash-chained AuditLog writer (v1.1 WP5 hardened).

Integrity invariants:
* Distinguishes genuine SQLite lock/busy contention from unrelated database errors
  (e.g., missing table, disk I/O, readonly database, corruption) which always propagate.
* Uses isolated ``BEGIN IMMEDIATE`` transactions for cross-process hash-chain ordering.
* Never commits unrelated pending ORM changes on a caller's SQLAlchemy session.
"""

from __future__ import annotations

import hashlib
import random
import sqlite3
import threading
import time
from datetime import datetime, timezone
from sqlalchemy import desc
from sqlalchemy.orm import Session
from drishti.core.models import AuditLog

_AUDIT_CHAIN_LOCK = threading.RLock()
_LOCK_PROBE_TIMEOUT_MS = 350
_MAX_CONTENTION_RETRIES = 6


def is_sqlite_lock_error(exc: BaseException) -> bool:
    """Returns True strictly for transient SQLite lock/busy contention errors."""
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    msg = str(exc).lower()
    return ("locked" in msg) or ("busy" in msg)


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


def _compute_row_hash(
    prev_hash: str,
    ts: datetime,
    action: str,
    target: str,
    technique: str,
    allowed: bool,
    reason: str,
) -> str:
    payload = f"{prev_hash}|{ts.isoformat()}|{action}|{target}|{technique}|{allowed}|{reason}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _append_via_isolated_sqlite(
    db_path: str,
    action: str,
    target: str,
    technique: str,
    allowed: bool,
    reason: str,
    *,
    busy_timeout_ms: int = 30000,
) -> tuple[int, datetime, str, str]:
    """Atomically appends one audit row inside BEGIN IMMEDIATE on an isolated SQLite connection."""
    conn = sqlite3.connect(db_path, timeout=max(0.001, busy_timeout_ms / 1000.0), isolation_level=None)
    try:
        conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = str(row[0]) if row else ("0" * 64)
        ts = datetime.now(timezone.utc).replace(microsecond=0)
        row_hash = _compute_row_hash(prev_hash, ts, action, target, technique, bool(allowed), reason)
        ts_naive_str = ts.replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")
        cur = conn.execute(
            """
            INSERT INTO audit_log (ts, action, target, technique, allowed, reason, prev_hash, row_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts_naive_str, action, target, technique, 1 if allowed else 0, reason, prev_hash, row_hash),
        )
        new_id = int(cur.lastrowid)
        conn.execute("COMMIT")
        return new_id, ts, prev_hash, row_hash
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def _append_via_isolated_sqlite_with_retry(
    db_path: str,
    action: str,
    target: str,
    technique: str,
    allowed: bool,
    reason: str,
    *,
    busy_timeout_ms: int = 30000,
) -> tuple[int, datetime, str, str]:
    last_exc: sqlite3.OperationalError | None = None
    for attempt in range(_MAX_CONTENTION_RETRIES):
        try:
            return _append_via_isolated_sqlite(
                db_path, action, target, technique, allowed, reason, busy_timeout_ms=busy_timeout_ms
            )
        except sqlite3.OperationalError as exc:
            if not is_sqlite_lock_error(exc):
                raise
            last_exc = exc
            time.sleep(0.02 * (attempt + 1) + random.uniform(0.0, 0.02))
    assert last_exc is not None
    raise last_exc


def _append_via_session(
    db: Session,
    action: str,
    target: str,
    technique: str,
    allowed: bool,
    safe_reason: str,
) -> AuditLog:
    """Appends the audit row inside the caller's active transaction using flush() only (never commit())."""
    last = db.query(AuditLog).order_by(desc(AuditLog.id)).first()
    prev_hash = last.row_hash if last else ("0" * 64)
    ts = datetime.now(timezone.utc).replace(microsecond=0)
    row_hash = _compute_row_hash(
        prev_hash, ts, action, target, technique, bool(allowed), safe_reason
    )
    entry = AuditLog(
        ts=ts,
        action=action,
        target=target,
        technique=technique,
        allowed=bool(allowed),
        reason=safe_reason,
        prev_hash=prev_hash,
        row_hash=row_hash,
    )
    db.add(entry)
    db.flush()
    return entry


def _session_has_pending_orm_changes(db: Session) -> bool:
    return bool(db.new or db.dirty or db.deleted)


def append_audit_event(
    db: Session,
    action: str,
    target: str,
    technique: str,
    allowed: bool,
    reason: str,
    *,
    commit: bool = False,
    preserve_reason: bool = False,
) -> AuditLog:
    """Appends a serialized hash-chained row to audit_log compatible with verify_audit_chain()."""
    safe_reason = str(reason) if preserve_reason else str(reason).replace("\r", " ").replace("\n", " ")[:240]

    with _AUDIT_CHAIN_LOCK:
        db_path = _sqlite_db_path(db)
        if commit and db_path is not None:
            try:
                new_id, ts, prev_hash, row_hash = _append_via_isolated_sqlite(
                    db_path, action, target, technique, bool(allowed), safe_reason,
                    busy_timeout_ms=_LOCK_PROBE_TIMEOUT_MS,
                )
            except sqlite3.OperationalError as exc:
                if not is_sqlite_lock_error(exc):
                    raise
                if db.in_transaction():
                    return _append_via_session(db, action, target, technique, allowed, safe_reason)
                new_id, ts, prev_hash, row_hash = _append_via_isolated_sqlite_with_retry(
                    db_path, action, target, technique, bool(allowed), safe_reason,
                    busy_timeout_ms=30000,
                )

            if not _session_has_pending_orm_changes(db) and not db.in_transaction():
                db.expire_all()
            return AuditLog(
                id=new_id,
                ts=ts,
                action=action,
                target=target,
                technique=technique,
                allowed=bool(allowed),
                reason=safe_reason,
                prev_hash=prev_hash,
                row_hash=row_hash,
            )

        caller_had_txn = _session_has_pending_orm_changes(db) or db.in_transaction()
        entry = _append_via_session(db, action, target, technique, allowed, safe_reason)
        if commit and not caller_had_txn:
            db.commit()
        return entry
