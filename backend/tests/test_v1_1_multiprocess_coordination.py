"""Drishti v1.1 WP3, WP4 & WP7 Multiprocess Coordination Tests."""

from datetime import datetime, timedelta, timezone
import multiprocessing
from pathlib import Path

from drishti.core.coordination import (
    ScanConflictError,
    acquire_scan_lease,
    acquire_scan_lease_sqlite,
    release_scan_lease,
    renew_scan_lease,
    signal_scan_cancellation,
    try_acquire_scheduler_lease,
    try_acquire_scheduler_lease_sqlite,
)
from drishti.core.db import build_engine, get_session_factory
from drishti.core.models import Scan, ScanLease, SchedulerLease
from drishti.core.scope_guard import verify_audit_chain


def _proc_try_acquire_scan(db_path: str, barrier, queue, worker_label: str):
    barrier.wait(timeout=10.0)
    try:
        res = acquire_scan_lease_sqlite(db_path, mode="fixture", owner_id=worker_label, ttl_sec=120)
        queue.put(("acquired", worker_label, res["scan_id"]))
    except ScanConflictError as exc:
        queue.put(("conflict", worker_label, str(exc)))
    except Exception as exc:
        queue.put(("error", worker_label, f"{type(exc).__name__}: {exc}"))


def _proc_try_acquire_scheduler(db_path: str, barrier, queue, worker_label: str):
    barrier.wait(timeout=10.0)
    try:
        won = try_acquire_scheduler_lease_sqlite(db_path, owner_id=worker_label, ttl_sec=60)
        queue.put(("ok", worker_label, won))
    except Exception as exc:
        queue.put(("error", worker_label, f"{type(exc).__name__}: {exc}"))


def _proc_remote_cancel_signal(db_path: str, scan_id: int, queue):
    SessionLocal = get_session_factory(f"sqlite:///{db_path}")
    with SessionLocal() as db:
        queue.put(signal_scan_cancellation(db, scan_id=scan_id, actor="remote-admin", local_event_signaled=False))


def test_multiprocess_scan_exclusivity_only_one_os_process_acquires(tmp_path: Path):
    db_file = tmp_path / "mp_scan.db"
    build_engine(f"sqlite:///{db_file}").dispose()

    ctx = multiprocessing.get_context("spawn")
    barrier, queue = ctx.Barrier(3), ctx.Queue()
    procs = [ctx.Process(target=_proc_try_acquire_scan, args=(str(db_file), barrier, queue, f"proc-{i}")) for i in range(3)]
    for p in procs: p.start()
    for p in procs:
        p.join(timeout=20.0)
        assert p.exitcode == 0

    results = [queue.get(timeout=5.0) for _ in range(3)]
    acquired = [r for r in results if r[0] == "acquired"]
    conflicts = [r for r in results if r[0] == "conflict"]
    assert len(acquired) == 1 and len(conflicts) == 2

    winner_owner, winner_scan_id = acquired[0][1], acquired[0][2]
    SessionLocal = get_session_factory(f"sqlite:///{db_file}")
    with SessionLocal() as db:
        release_scan_lease(db, scan_id=winner_scan_id, owner_id="wrong-owner")
        assert db.get(ScanLease, "active_scan") is not None
        release_scan_lease(db, scan_id=winner_scan_id, owner_id=winner_owner)
        assert db.get(ScanLease, "active_scan") is None


def test_cross_process_cancellation_does_not_falsely_cancel_and_expired_worker_marks_failed(tmp_path: Path):
    db_file = tmp_path / "mp_cancel.db"
    SessionLocal = get_session_factory(f"sqlite:///{db_file}")
    with SessionLocal() as db:
        scan_id = acquire_scan_lease(db, mode="fixture", owner_id="proc-owner-A", ttl_sec=120)["scan_id"]

    ctx = multiprocessing.get_context("spawn")
    q = ctx.Queue()
    p = ctx.Process(target=_proc_remote_cancel_signal, args=(str(db_file), scan_id, q))
    p.start()
    p.join(timeout=20.0)
    assert p.exitcode == 0

    cancel_res = q.get(timeout=5.0)
    assert cancel_res["status"] == "cancelling" and cancel_res["cancellation_confirmed"] is False and cancel_res["ownership_state"] == "active_remote"

    with SessionLocal() as db:
        s = db.get(Scan, scan_id)
        assert s is not None and s.status == "running" and s.cancel_requested is True
        assert renew_scan_lease(db, scan_id=scan_id, owner_id="proc-owner-A", ttl_sec=120) is True

        lease_row = db.get(ScanLease, "active_scan")
        assert lease_row is not None
        lease_row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
        db.commit()

        lost_res = signal_scan_cancellation(db, scan_id=scan_id, actor="ops-admin", local_event_signaled=False)
        assert lost_res["status"] == "failed" and lost_res["cancellation_confirmed"] is False and lost_res["ownership_state"] == "lost"
        assert db.get(Scan, scan_id).status == "failed"
        assert db.get(ScanLease, "active_scan") is None
        assert verify_audit_chain(db)["valid"] is True


def test_stale_scan_lease_recovered_automatically_by_next_acquire(tmp_path: Path):
    db_file = tmp_path / "stale_lease.db"
    SessionLocal = get_session_factory(f"sqlite:///{db_file}")
    with SessionLocal() as db:
        first_id = acquire_scan_lease(db, mode="fixture", owner_id="dead-worker", ttl_sec=30)["scan_id"]
        lease_row = db.get(ScanLease, "active_scan")
        lease_row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        db.commit()

        second = acquire_scan_lease(db, mode="fixture", owner_id="new-worker", ttl_sec=120)
        assert second["scan_id"] != first_id and first_id in second["recovered_scan_ids"]
        assert db.get(Scan, first_id).status == "failed"
        release_scan_lease(db, scan_id=second["scan_id"], owner_id="new-worker")
        assert verify_audit_chain(db)["valid"] is True


def test_multiprocess_scheduler_single_owner_lease_and_expired_recovery(tmp_path: Path):
    db_file = tmp_path / "mp_sched.db"
    build_engine(f"sqlite:///{db_file}").dispose()

    ctx = multiprocessing.get_context("spawn")
    barrier, queue = ctx.Barrier(3), ctx.Queue()
    procs = [ctx.Process(target=_proc_try_acquire_scheduler, args=(str(db_file), barrier, queue, f"sched-{i}")) for i in range(3)]
    for p in procs: p.start()
    for p in procs:
        p.join(timeout=20.0)
        assert p.exitcode == 0

    results = [queue.get(timeout=5.0) for _ in range(3)]
    winners = [r[1] for r in results if r[2] is True]
    assert len(winners) == 1

    SessionLocal = get_session_factory(f"sqlite:///{db_file}")
    with SessionLocal() as db:
        row = db.get(SchedulerLease, "global_scheduler")
        row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        db.commit()
        assert try_acquire_scheduler_lease(db, owner_id="recovery-sched", ttl_sec=60) is True
        db.expire_all()
        assert db.get(SchedulerLease, "global_scheduler").owner_id == "recovery-sched"
