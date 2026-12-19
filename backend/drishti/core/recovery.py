"""Recovery for scans abandoned by an abrupt process or container death (v1.1 lease-aware)."""

from datetime import datetime, timezone
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.models import Scan, ScanLease

INTERRUPTED_REASON = "interrupted: process terminated before the scan completed"


def reconcile_interrupted_scans(db: Session, *, respect_live_leases: bool = True) -> dict:
    orphans = db.query(Scan).filter(Scan.status == "running").all()
    if not orphans:
        return {"reconciled": 0, "scan_ids": []}

    now = datetime.now(timezone.utc)
    active_lease = db.get(ScanLease, "active_scan")
    live_leased_scan_id: int | None = None
    if active_lease is not None and active_lease.expires_at is not None:
        exp = active_lease.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if respect_live_leases and exp > now and active_lease.scan_id is not None:
            live_leased_scan_id = active_lease.scan_id

    reconciled_ids: list[int] = []
    for scan in orphans:
        if live_leased_scan_id is not None and scan.id == live_leased_scan_id:
            continue
        stats = dict(scan.stats or {})
        stats["error"] = INTERRUPTED_REASON
        stats["interrupted_at"] = now.isoformat()
        scan.status = "failed"
        scan.stats = stats
        if scan.finished_at is None:
            scan.finished_at = now
        reconciled_ids.append(scan.id)

    if active_lease is not None and active_lease.scan_id in reconciled_ids:
        db.delete(active_lease)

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

    if reconciled_ids:
        db.commit()
    return {"reconciled": len(reconciled_ids), "scan_ids": reconciled_ids}
