"""Serialized, tamper-evident SHA-256 hash-chained AuditLog writer (SEC-03 & TD-06 fix)."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
from datetime import datetime, timezone
from sqlalchemy import desc
from sqlalchemy.orm import Session
from drishti.core.models import AuditLog

_AUDIT_CHAIN_LOCK = threading.RLock()

# Short probe used to detect whether the caller's own session already holds the
# SQLite write lock. Using the full 30s contention timeout here would stall every
# guard call for the whole busy_timeout before falling back (observed: a single
# fixture scan taking 5+ minutes instead of ~2 seconds).
_LOCK_PROBE_TIMEOUT_MS = 750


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
    """Atomically appends one audit row inside BEGIN IMMEDIATE on an isolated SQLite connection.

    Prevents both cross-thread/cross-process prev_hash fork races (SEC-03) and premature commits
    of a caller's outer SQLAlchemy transaction (TD-06).

    ``busy_timeout_ms`` may be shortened by the caller to probe for an already-held write
    lock without stalling for the full contention timeout.
    """
    conn = sqlite3.connect(db_path, timeout=max(0.001, busy_timeout_ms / 1000.0), isolation_level=None)
    try:
        conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = str(row[0]) if row else ("0" * 64)
        ts = datetime.now(timezone.utc).replace(microsecond=0)
        row_hash = _compute_row_hash(prev_hash, ts, action, target, technique, bool(allowed), reason)
        # Store naive UTC string matching SQLAlchemy's SQLite DateTime format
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


def _append_via_session(
    db: Session,
    action: str,
    target: str,
    technique: str,
    allowed: bool,
    safe_reason: str,
) -> AuditLog:
    """Appends the audit row inside the caller's transaction (no flush/commit here)."""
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
    """Appends a serialized hash-chained row to audit_log compatible with verify_audit_chain().

    * When ``commit=True`` on file-backed SQLite, uses an isolated ``BEGIN IMMEDIATE`` write
      connection so concurrent threads/processes never fork ``prev_hash`` AND caller ORM
      state is never prematurely committed.
    * When ``commit=False`` (caller binds FK to ``entry.id`` inside its own transaction),
      serializes with ``_AUDIT_CHAIN_LOCK`` on ``db`` and flushes cleanly.
    """
    safe_reason = str(reason) if preserve_reason else str(reason).replace("\r", " ").replace("\n", " ")[:240]

    with _AUDIT_CHAIN_LOCK:
        db_path = _sqlite_db_path(db)
        if commit and db_path is not None:
            try:
                new_id, ts, prev_hash, row_hash = _append_via_isolated_sqlite(
                    db_path, action, target, technique, bool(allowed), safe_reason,
                    busy_timeout_ms=_LOCK_PROBE_TIMEOUT_MS,
                )
            except sqlite3.OperationalError:
                # The caller's session may still hold this database's write lock
                # (rows flushed but not yet committed - db.new/dirty are already
                # empty at that point, so the ORM cannot see it). BEGIN IMMEDIATE on
                # an isolated connection would otherwise block for the full contention
                # timeout and raise "database is locked".
                #
                # Only fall back when the session is itself inside a transaction AND we
                # already hold the process-wide chain lock; that makes the caller's own
                # transaction the correct place to record the row (no prev_hash fork is
                # possible because this thread holds _AUDIT_CHAIN_LOCK).
                if db.in_transaction():
                    entry = _append_via_session(
                        db, action, target, technique, allowed, safe_reason
                    )
                    db.commit()
                    return entry
                # Not our lock: genuine cross-process contention. Retry with the full
                # busy timeout rather than silently degrading the serialization guarantee.
                new_id, ts, prev_hash, row_hash = _append_via_isolated_sqlite(
                    db_path, action, target, technique, bool(allowed), safe_reason
                )
            else:
                # Refresh caller's read snapshot ONLY when it holds no uncommitted ORM changes
                if not db.new and not db.dirty and not db.deleted:
                    db.rollback()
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

        last = db.query(AuditLog).order_by(desc(AuditLog.id)).first()
        prev_hash = last.row_hash if last else ("0" * 64)
        ts = datetime.now(timezone.utc).replace(microsecond=0)
        row_hash = _compute_row_hash(prev_hash, ts, action, target, technique, bool(allowed), safe_reason)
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
        if commit:
            db.commit()
        return entry
