"""Drishti v1.1 WP5 & WP6 Tests: Multiprocess Audit Integrity, Caller Rollback Isolation & DB-Enforced Notification Dedup."""

import multiprocessing
import sqlite3
import threading
from pathlib import Path
from unittest.mock import patch
import pytest

from drishti.core.audit_helper import append_audit_event, is_sqlite_lock_error
from drishti.core.db import build_engine, get_session_factory
from drishti.core.models import Asset, Notification
from drishti.core.scope_guard import verify_audit_chain
from drishti.services.notification_service import create_notification_dedup, ensure_default_preferences


def _proc_audit_writer(db_path: str, proc_idx: int, count: int, queue):
    try:
        SessionLocal = get_session_factory(f"sqlite:///{db_path}")
        with SessionLocal() as db:
            for step in range(count):
                append_audit_event(db, "mp_audit_event", f"p{proc_idx}-s{step}.demobank.test", "passive", True, f"p={proc_idx};s={step}", commit=True)
        queue.put(("ok", proc_idx))
    except Exception as exc:
        queue.put(("error", f"{type(exc).__name__}: {exc}"))


def test_audit_distinguishes_lock_errors_from_non_lock_operational_errors(tmp_path: Path):
    assert is_sqlite_lock_error(sqlite3.OperationalError("database is locked")) is True
    assert is_sqlite_lock_error(sqlite3.OperationalError("database table is busy")) is True
    assert is_sqlite_lock_error(sqlite3.OperationalError("no such table: audit_log")) is False
    assert is_sqlite_lock_error(sqlite3.OperationalError("attempt to write a readonly database")) is False

    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'err_check.db'}")
    with SessionLocal() as db:
        with patch("drishti.core.audit_helper._append_via_isolated_sqlite", side_effect=sqlite3.OperationalError("attempt to write a readonly database")):
            with pytest.raises(sqlite3.OperationalError, match="readonly"):
                append_audit_event(db, "test", "t", "passive", True, "r", commit=True)


def test_audit_writer_never_commits_caller_unrelated_pending_orm_changes(tmp_path: Path):
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'caller_boundary.db'}")

    with SessionLocal() as db:
        db.add(Asset(fqdn="uncommitted-a.demobank.test", first_seen_scan=1, last_seen_scan=1, status="active"))
        append_audit_event(db, "scope_check", "www.demobank.test", "passive", True, "ok", commit=True)
        db.rollback()
    with SessionLocal() as db:
        assert db.query(Asset).filter_by(fqdn="uncommitted-a.demobank.test").first() is None
        assert verify_audit_chain(db)["valid"] is True

    with SessionLocal() as db:
        db.add(Asset(fqdn="flushed-uncommitted-b.demobank.test", first_seen_scan=1, last_seen_scan=1, status="active"))
        db.flush()
        append_audit_event(db, "scope_check_in_txn", "www.demobank.test", "passive", True, "ok", commit=True)
        db.rollback()
    with SessionLocal() as db:
        assert db.query(Asset).filter_by(fqdn="flushed-uncommitted-b.demobank.test").first() is None
        assert verify_audit_chain(db)["valid"] is True


def test_multiprocess_audit_writers_maintain_valid_hash_chain(tmp_path: Path):
    db_file = tmp_path / "mp_audit.db"
    build_engine(f"sqlite:///{db_file}").dispose()

    ctx = multiprocessing.get_context("spawn")
    queue = ctx.Queue()
    procs = [ctx.Process(target=_proc_audit_writer, args=(str(db_file), i, 15, queue)) for i in range(4)]
    for p in procs: p.start()
    for p in procs:
        p.join(timeout=30.0)
        assert p.exitcode == 0

    results = [queue.get(timeout=5.0) for _ in range(4)]
    assert all(r[0] == "ok" for r in results)

    SessionLocal = get_session_factory(f"sqlite:///{db_file}")
    with SessionLocal() as db:
        chain = verify_audit_chain(db)
        assert chain["valid"] is True and chain["entries"] == 60


def test_notification_db_unique_constraint_handles_concurrent_duplicate_inserts(tmp_path: Path):
    db_file = tmp_path / "notif_race.db"
    SessionLocal = get_session_factory(f"sqlite:///{db_file}")
    with SessionLocal() as db:
        ensure_default_preferences(db)

    errors: list[Exception] = []
    barrier = threading.Barrier(8)

    def _worker():
        try:
            barrier.wait(timeout=5.0)
            with SessionLocal() as db:
                create_notification_dedup(
                    db, dedup_key="race:scan:1:asset:uat.demobank.test:NEW", entity_type="asset",
                    entity_key="uat.demobank.test", severity="Critical", title="Race test alert",
                    summary="Concurrent insert deduplication check", channel="in_app", commit=True,
                )
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for t in threads: t.start()
    for t in threads: t.join()

    assert errors == []
    with SessionLocal() as db:
        rows = db.query(Notification).filter_by(dedup_key="race:scan:1:asset:uat.demobank.test:NEW", channel="in_app").all()
        assert len(rows) == 1
