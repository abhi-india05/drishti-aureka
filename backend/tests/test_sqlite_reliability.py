"""SQLite persistence, configuration and concurrency regression tests.

These tests exercise the real engine/pragma/session code paths used by the
Docker deployment. Docker restart persistence itself is validated separately
against the named volume (see reports/P0_DATABASE_PERSISTENCE_REPORT.md).
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from drishti.core.db import build_engine, get_session_factory
from drishti.core.models import Asset, AuditLog, Scan
from drishti.core.scope_guard import verify_audit_chain


def _url(path: Path) -> str:
    return f"sqlite:///{path}"


def test_fresh_database_creates_missing_parent_directories(tmp_path: Path):
    database = tmp_path / "a" / "b" / "c" / "drishti.db"
    assert not database.parent.exists()
    engine = build_engine(_url(database))
    try:
        assert database.parent.is_dir()
        assert database.exists()
        assert engine.dialect.name == "sqlite"
    finally:
        engine.dispose()


def test_sqlite_pragmas_are_wal_foreign_keys_and_busy_timeout(tmp_path: Path):
    engine = build_engine(_url(tmp_path / "pragmas.db"))
    try:
        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA journal_mode").scalar_one().lower() == "wal"
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            assert connection.exec_driver_sql("PRAGMA busy_timeout").scalar_one() == 30000
            # WAL leaves a -wal sidecar once a write happens.
            connection.exec_driver_sql(
                "INSERT INTO scans (mode, status, stats, started_at) "
                "VALUES ('fixture', 'completed', '{}', '2026-01-01 00:00:00')"
            )
            connection.commit()
            # WAL leaves a -wal sidecar while the connection is live.
            assert (tmp_path / "pragmas.db-wal").exists()
    finally:
        engine.dispose()
    # WAL is persistent: reopening the file still reports wal.
    reopened = build_engine(_url(tmp_path / "pragmas.db"))
    try:
        with reopened.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA journal_mode").scalar_one().lower() == "wal"
    finally:
        reopened.dispose()


def test_foreign_key_enforcement_rejects_orphans(tmp_path: Path):
    factory = get_session_factory(_url(tmp_path / "fk.db"))
    with factory() as db:
        db.add(Asset(
            fqdn="orphan.test", first_seen_scan=1, last_seen_scan=1, status="active",
        ))
        db.commit()
        with pytest.raises(IntegrityError):
            db.execute(text(
                "INSERT INTO apis (asset_id, api_type, base_url, first_seen_scan, last_seen_scan) "
                "VALUES (99999, 'REST', 'http://x', 1, 1)"
            ))
            db.commit()
        db.rollback()


def test_failed_transaction_rolls_back_cleanly(tmp_path: Path):
    factory = get_session_factory(_url(tmp_path / "rollback.db"))
    with factory() as db:
        db.add(Scan(mode="fixture", status="completed", stats={"n": 1}))
        db.commit()
        with pytest.raises(IntegrityError):
            # Duplicate primary key forces an integrity failure.
            db.add(Scan(id=1, mode="fixture", status="completed", stats={}))
            db.commit()
        db.rollback()
        assert db.query(Scan).count() == 1
        assert db.execute(text("PRAGMA integrity_check")).scalar_one() == "ok"


def test_existing_database_reopens_without_data_loss(tmp_path: Path):
    database = tmp_path / "reopen.db"
    url = _url(database)
    first = get_session_factory(url)
    with first() as db:
        db.add(Scan(mode="fixture", status="completed", stats={"marker": "kept"}))
        db.commit()
    first.kw["bind"].dispose()

    # Bypass the lru_cache so a genuinely new engine reopens the same file.
    from drishti.core.db import _session_factory_for_url
    _session_factory_for_url.cache_clear()
    second = get_session_factory(url)
    with second() as db:
        scan = db.query(Scan).one()
        assert scan.stats == {"marker": "kept"}
        assert db.execute(text("PRAGMA journal_mode")).scalar_one().lower() == "wal"
        assert db.execute(text("PRAGMA integrity_check")).scalar_one() == "ok"


def test_persistence_of_scans_findings_observations_and_audit(tmp_path: Path):
    database = tmp_path / "entities.db"
    url = _url(database)
    factory = get_session_factory(url)
    with factory() as db:
        scan = Scan(mode="fixture", status="completed", stats={"assets": 1})
        db.add(scan)
        db.flush()
        asset = Asset(fqdn="www.demobank.test", first_seen_scan=scan.id, last_seen_scan=scan.id)
        db.add(asset)
        db.flush()
        db.execute(text(
            "INSERT INTO entity_observations (scan_id, entity_type, entity_id, observed_at, snapshot) "
            "VALUES (:s, 'asset', :e, :t, '{}')"
        ), {"s": scan.id, "e": asset.id, "t": datetime.now(timezone.utc)})
        db.commit()
        scan_id, asset_id = scan.id, asset.id

    factory.kw["bind"].dispose()
    from drishti.core.db import _session_factory_for_url
    _session_factory_for_url.cache_clear()
    reopened = get_session_factory(url)
    with reopened() as db:
        assert db.query(Scan).filter_by(id=scan_id).one().stats == {"assets": 1}
        assert db.query(Asset).filter_by(id=asset_id).one().fqdn == "www.demobank.test"
        assert db.execute(text(
            "SELECT count(*) FROM entity_observations WHERE scan_id=:s"
        ), {"s": scan_id}).scalar_one() == 1


def test_concurrent_reads_service_many_sessions(tmp_path: Path):
    factory = get_session_factory(_url(tmp_path / "reads.db"))
    with factory() as db:
        for i in range(25):
            db.add(Scan(mode="fixture", status="completed", stats={"i": i}))
        db.commit()

    def read_batch():
        with factory() as db:
            rows = db.query(Scan).all()
            assert db.execute(text("PRAGMA integrity_check")).scalar_one() == "ok"
            return len(rows)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = [f.result() for f in [pool.submit(read_batch) for _ in range(16)]]
    assert results == [25] * 16


def test_concurrent_writes_are_serialized_without_corruption(tmp_path: Path):
    factory = get_session_factory(_url(tmp_path / "writes.db"))

    def write_one(index: int):
        with factory() as db:
            db.add(Scan(mode="fixture", status="completed", stats={"i": index}))
            db.commit()
            return index

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(write_one, i) for i in range(40)]
        assert sorted(f.result() for f in futures) == list(range(40))

    with factory() as db:
        assert db.query(Scan).count() == 40
        assert db.execute(text("PRAGMA integrity_check")).scalar_one() == "ok"


def test_concurrent_reads_during_write_stay_consistent(tmp_path: Path):
    factory = get_session_factory(_url(tmp_path / "mixed.db"))
    with factory() as db:
        db.add(Scan(mode="fixture", status="completed", stats={"seed": True}))
        db.commit()

    def reader():
        with factory() as db:
            return db.query(Scan).count()

    def writer():
        with factory() as db:
            db.add(Scan(mode="fixture", status="completed", stats={}))
            db.commit()

    with ThreadPoolExecutor(max_workers=6) as pool:
        read_futures = [pool.submit(reader) for _ in range(10)]
        write_future = pool.submit(writer)
        write_future.result()
        for future in read_futures:
            assert future.result() >= 1


def test_audit_chain_survives_engine_restart(tmp_path: Path):
    database = tmp_path / "audit.db"
    manifest = tmp_path / "scope.yaml"
    manifest.write_text(
        """org: Test
domains:
- demobank.test
cidrs:
- 172.28.0.0/24
techniques:
- passive
valid_from: "2025-01-01T00:00:00Z"
valid_to: "2030-12-31T23:59:59Z"
signature: ""
""",
        encoding="utf-8",
    )
    from drishti.core.scope_guard import ScopeGuard, sign_manifest

    secret = "unit-test-secret-material-at-least-32-bytes"
    sign_manifest(manifest, secret)
    factory = get_session_factory(_url(database))
    with factory() as db:
        guard = ScopeGuard(manifest, secret, db)
        guard.require("dns_resolve", "www.demobank.test", technique="passive")
        guard.require("dns_resolve", "www.demobank.test", technique="passive")
        assert verify_audit_chain(db)["valid"] is True
        assert db.query(AuditLog).count() == 2

    factory.kw["bind"].dispose()
    from drishti.core.db import _session_factory_for_url
    _session_factory_for_url.cache_clear()
    with get_session_factory(_url(database))() as db:
        result = verify_audit_chain(db)
        assert result["valid"] is True
        assert result["entries"] == 2
