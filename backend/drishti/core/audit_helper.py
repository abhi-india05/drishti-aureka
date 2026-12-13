import hashlib
from datetime import datetime, timezone
from sqlalchemy import desc
from sqlalchemy.orm import Session
from drishti.core.models import AuditLog


def append_audit_event(
    db: Session,
    action: str,
    target: str,
    technique: str,
    allowed: bool,
    reason: str,
    *,
    commit: bool = False,
) -> AuditLog:
    """Appends a hash-chained row to audit_log using the exact canonical payload verified by verify_audit_chain."""
    last = db.query(AuditLog).order_by(desc(AuditLog.id)).first()
    prev_hash = last.row_hash if last else "0" * 64
    ts = datetime.now(timezone.utc).replace(microsecond=0)
    safe_reason = str(reason).replace("\r", " ").replace("\n", " ")[:240]
    payload = f"{prev_hash}|{ts.isoformat()}|{action}|{target}|{technique}|{allowed}|{safe_reason}"
    row_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    entry = AuditLog(
        ts=ts,
        action=action,
        target=target,
        technique=technique,
        allowed=allowed,
        reason=safe_reason,
        prev_hash=prev_hash,
        row_hash=row_hash,
    )
    db.add(entry)
    db.flush()
    if commit:
        db.commit()
    return entry
