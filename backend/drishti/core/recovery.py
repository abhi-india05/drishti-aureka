"""Recovery for scans abandoned by an abrupt process or container death.

A scan is marked ``running`` before its stages execute. If the process is killed
(Docker engine crash, OOM, ``SIGKILL``) the status is never updated, so the row
stays ``running`` indefinitely and misrepresents a live operation.

``reconcile_interrupted_scans`` closes that gap at startup: any scan still
``running`` when a new API process begins is, by definition, orphaned (the new
process cannot own a scan started before it). It is marked ``failed`` with an
explicit reason.

Guarantees:
* Interrupted scans are never marked ``completed``.
* Observations, findings, evidence and historical audit rows are untouched.
* Each recovery is recorded in the tamper-evident audit chain.
* The operation is idempotent; repeated calls reconcile nothing further.
"""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.models import Scan

INTERRUPTED_REASON = "interrupted: process terminated before the scan completed"


def reconcile_interrupted_scans(db: Session) -> dict:
    """Marks any pre-existing ``running`` scans as failed. Safe to call repeatedly."""
    orphans = db.query(Scan).filter(Scan.status == "running").all()
    if not orphans:
        return {"reconciled": 0, "scan_ids": []}

    now = datetime.now(timezone.utc)
    reconciled_ids: list[int] = []

    for scan in orphans:
        stats = dict(scan.stats or {})
        stats["error"] = INTERRUPTED_REASON
        stats["interrupted_at"] = now.isoformat()
        scan.status = "failed"
        scan.stats = stats
        # Record when the scan stopped being live. This is a recovery timestamp,
        # not a completion timestamp: status remains "failed".
        if scan.finished_at is None:
            scan.finished_at = now
        reconciled_ids.append(scan.id)

    # One audit entry per recovered scan keeps the chain legible per target.
    for scan_id in reconciled_ids:
        append_audit_event(
            db,
            action="scan_reconciled_interrupted",
            target=f"scan:{scan_id}",
            technique="internal_recovery",
            allowed=True,
            reason=INTERRUPTED_REASON,
            commit=False,
        )

    db.commit()
    return {"reconciled": len(reconciled_ids), "scan_ids": reconciled_ids}
