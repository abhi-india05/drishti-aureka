"""Interrupted-scan reconciliation tests.

Covers the recovery gap where a scan killed by an abrupt process/container death
stays ``running`` forever. Reconciliation must:
  * mark orphaned scans as failed (never completed),
  * attach a clear reason and recovery timestamp,
  * leave observations/findings/evidence intact,
  * append an audit entry and keep the hash chain valid,
  * be idempotent across repeated startups.
"""

from datetime import datetime, timezone
from pathlib import Path

from drishti.core.db import get_session_factory
from drishti.core.models import AuditLog, EntityObservation, Scan
from drishti.core.recovery import INTERRUPTED_REASON, reconcile_interrupted_scans
from drishti.core.scope_guard import verify_audit_chain


def _make_scan(db, status: str = "running", stats=None) -> Scan:
    scan = Scan(mode="fixture", status=status, stats=stats or {})
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def test_interrupted_scan_is_reconciled_as_failed_not_completed(tmp_path: Path):
    factory = get_session_factory(f"sqlite:///{tmp_path / 'recovery.db'}")
    with factory() as db:
        scan = _make_scan(db, status="running")
        scan_id = scan.id

        result = reconcile_interrupted_scans(db)
        assert result["reconciled"] == 1
        assert result["scan_ids"] == [scan_id]

        recovered = db.get(Scan, scan_id)
        assert recovered.status == "failed"
        assert recovered.status != "completed"
        assert recovered.stats["error"] == INTERRUPTED_REASON
        assert "interrupted_at" in recovered.stats


def test_reconciliation_is_idempotent_across_restarts(tmp_path: Path):
    factory = get_session_factory(f"sqlite:///{tmp_path / 'idem.db'}")
    with factory() as db:
        _make_scan(db, status="running")
        first = reconcile_interrupted_scans(db)
        assert first["reconciled"] == 1

        # Simulate a second startup with a fresh session.
        second = reconcile_interrupted_scans(db)
        assert second["reconciled"] == 0
        assert second["scan_ids"] == []

        third = reconcile_interrupted_scans(db)
        assert third["reconciled"] == 0

        # Exactly one reconciliation audit row exists despite three startups.
        actions = [
            r.action for r in db.query(AuditLog).filter_by(action="scan_reconciled_interrupted").all()
        ]
        assert len(actions) == 1


def test_reconciliation_preserves_completed_scans_and_observations(tmp_path: Path):
    factory = get_session_factory(f"sqlite:///{tmp_path / 'preserve.db'}")
    with factory() as db:
        done = _make_scan(db, status="completed", stats={"assets_discovered": 11})
        running = _make_scan(db, status="running")
        done_id, running_id = done.id, running.id

        db.add(EntityObservation(
            scan_id=done_id, entity_type="asset", entity_id=1,
            observed_at=datetime.now(timezone.utc), snapshot={"is_shadow": True},
        ))
        db.commit()

        reconcile_interrupted_scans(db)

        # Completed scan and its observation are untouched.
        assert db.get(Scan, done_id).status == "completed"
        assert db.get(Scan, done_id).stats == {"assets_discovered": 11}
        assert db.query(EntityObservation).filter_by(scan_id=done_id).count() == 1
        # Only the orphaned scan changed.
        assert db.get(Scan, running_id).status == "failed"


def test_reconciliation_records_audit_and_chain_stays_valid(tmp_path: Path):
    factory = get_session_factory(f"sqlite:///{tmp_path / 'audit.db'}")
    with factory() as db:
        s1 = _make_scan(db, status="running")
        s2 = _make_scan(db, status="running")

        result = reconcile_interrupted_scans(db)
        assert result["reconciled"] == 2

        rows = db.query(AuditLog).filter_by(action="scan_reconciled_interrupted").all()
        assert len(rows) == 2
        assert {r.target for r in rows} == {f"scan:{s1.id}", f"scan:{s2.id}"}
        assert all(r.allowed is True for r in rows)
        assert all(r.technique == "internal_recovery" for r in rows)
        assert all(INTERRUPTED_REASON in r.reason for r in rows)

        assert verify_audit_chain(db)["valid"] is True


def test_no_running_scans_is_a_noop(tmp_path: Path):
    factory = get_session_factory(f"sqlite:///{tmp_path / 'noop.db'}")
    with factory() as db:
        _make_scan(db, status="completed")
        before_audit = db.query(AuditLog).count()
        result = reconcile_interrupted_scans(db)
        assert result == {"reconciled": 0, "scan_ids": []}
        assert db.query(AuditLog).count() == before_audit
