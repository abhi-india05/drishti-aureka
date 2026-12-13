import shutil
import sqlite3
import threading
from pathlib import Path
import pytest
from drishti.core.db import build_engine, get_session_factory
from drishti.core.migrations import (
    MIGRATIONS,
    Migration,
    run_migrations_for_engine,
    run_sqlite_migrations,
)
from drishti.core.models import AuditLog, EntityObservation, Scan, Technology
from drishti.core.scope_guard import verify_audit_chain

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_fresh_database_bootstrap_and_idempotent_migrations(tmp_path: Path):
    db_file = tmp_path / "fresh.db"
    engine = build_engine(f"sqlite:///{db_file}")
    with sqlite3.connect(str(db_file)) as conn:
        jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert jm.lower() == "wal"
        versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
        assert versions == [m.version for m in MIGRATIONS]
        tech_cols = {r[1] for r in conn.execute("PRAGMA table_info(technologies)").fetchall()}
        assert {"source_url", "fingerprint_method"}.issubset(tech_cols)
        # Re-running migrations is strictly idempotent
        res = run_sqlite_migrations(conn, db_path=db_file, create_backup=False)
        assert res["applied"] == []
        assert res["current_version"] == MIGRATIONS[-1].version
    engine.dispose()


def test_p0_database_upgrade_preserves_history_and_audit_chain(tmp_path: Path):
    # Create a realistic P0 schema copy (or copy the existing P0 DB if present in repo)
    db_file = tmp_path / "p0_copy.db"
    repo_db = REPO_ROOT / "data" / "drishti.db"
    if repo_db.exists():
        shutil.copy2(repo_db, db_file)
        with sqlite3.connect(str(db_file)) as conn:
            pre_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            pre_obs = conn.execute("SELECT COUNT(*) FROM entity_observations").fetchone()[0]
            pre_audit = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
            res = run_sqlite_migrations(conn, db_path=db_file, create_backup=True)
            assert res["backup_file"] is not None
            assert Path(res["backup_file"]).exists()
            assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == pre_scans
            assert conn.execute("SELECT COUNT(*) FROM entity_observations").fetchone()[0] == pre_obs
            assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == pre_audit
        SessionLocal = get_session_factory(f"sqlite:///{db_file}")
        with SessionLocal() as db:
            chain = verify_audit_chain(db)
            assert chain["valid"] is True
            assert chain["entries"] == pre_audit
    else:
        # Fallback synthetic P0 database without P1 tables/columns
        with sqlite3.connect(str(db_file)) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, mode TEXT, status TEXT, started_at DATETIME, finished_at DATETIME, stats JSON)")
            conn.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY, ts DATETIME, action TEXT, target TEXT, technique TEXT, allowed BOOLEAN, reason TEXT, prev_hash TEXT, row_hash TEXT)")
            conn.execute("CREATE TABLE technologies (id INTEGER PRIMARY KEY, asset_id INTEGER, product TEXT, vendor TEXT, version TEXT, upstream_version TEXT, distro TEXT, distro_pkg_rev TEXT, cpe TEXT, category TEXT, confidence FLOAT, first_seen_scan INTEGER, last_seen_scan INTEGER, status TEXT)")
            conn.execute("INSERT INTO scans (id, mode, status, stats) VALUES (1, 'lab', 'completed', '{}')")
            conn.commit()
            res = run_sqlite_migrations(conn, db_path=db_file, create_backup=True)
            assert res["current_version"] == MIGRATIONS[-1].version
            assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1


def test_failed_migration_rolls_back_cleanly(tmp_path: Path):
    db_file = tmp_path / "rollback.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE sentinel (id INTEGER PRIMARY KEY, val TEXT)")
        conn.execute("INSERT INTO sentinel (id, val) VALUES (1, 'intact')")
        conn.commit()

        def _broken(c: sqlite3.Connection) -> None:
            c.execute("INSERT INTO sentinel (id, val) VALUES (2, 'should_rollback')")
            raise RuntimeError("simulated migration failure")

        bad_suite = (Migration(99, "broken_test", _broken),)
        with pytest.raises(RuntimeError, match="simulated migration failure"):
            run_sqlite_migrations(conn, db_path=db_file, migrations=bad_suite, create_backup=False)

        rows = conn.execute("SELECT id, val FROM sentinel ORDER BY id").fetchall()
        assert rows == [(1, "intact")]
        applied = conn.execute("SELECT version FROM schema_migrations WHERE version=99").fetchall()
        assert applied == []


def test_concurrent_reads_and_writes_after_migration(tmp_path: Path):
    db_file = tmp_path / "concurrent.db"
    SessionLocal = get_session_factory(f"sqlite:///{db_file}")
    errors: list[Exception] = []

    def writer(idx: int):
        try:
            with SessionLocal() as db:
                db.add(Scan(mode="fixture", status="completed", stats={"worker": idx}))
                db.commit()
        except Exception as exc:
            errors.append(exc)

    def reader():
        try:
            with SessionLocal() as db:
                _ = db.query(Scan).count()
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(10)] + [
        threading.Thread(target=reader) for _ in range(10)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    with SessionLocal() as db:
        assert db.query(Scan).count() == 10


def test_cli_db_migrate_observes_and_reports_pending_migrations(tmp_path: Path):
    """Regression: build_engine must not pre-apply migrations for the CLI.

    Previously ``cmd_db_migrate`` called ``build_engine()`` (which migrated),
    so the command always reported ``applied: []`` and never created the
    pre-migration backup, making ``--no-backup`` meaningless.
    """
    db_file = tmp_path / "cli_target.db"
    engine = build_engine(f"sqlite:///{db_file}", apply_migrations=False)
    try:
        with sqlite3.connect(str(db_file)) as conn:
            # No migration bookkeeping exists yet, so the CLI must still observe
            # all three versions as pending (create_all may already have added
            # the P1 columns/tables on a brand-new file; migrations stay idempotent).
            assert conn.execute(
                "SELECT COUNT(*) FROM sqlite_master "
                "WHERE type='table' AND name='schema_migrations'"
            ).fetchone()[0] == 0

        # Seed a row so the pre-migration backup has something to preserve.
        with sqlite3.connect(str(db_file)) as conn:
            conn.execute(
                "INSERT INTO scans (mode, status, stats, started_at) "
                "VALUES ('fixture', 'completed', '{}', '2026-01-01 00:00:00')"
            )
            conn.commit()

        res = run_migrations_for_engine(engine, create_backup=True)
        assert res["applied"] == [f"{m.version:04d}_{m.name}" for m in MIGRATIONS]
        assert res["current_version"] == MIGRATIONS[-1].version
        assert res["backup_file"] is not None
        assert Path(res["backup_file"]).exists()

        # Second pass is idempotent and performs no new backup.
        again = run_migrations_for_engine(engine, create_backup=True)
        assert again["applied"] == []
        assert again["backup_file"] is None
    finally:
        engine.dispose()


def test_default_engine_build_still_applies_migrations(tmp_path: Path):
    """The API path must keep migrating automatically (P0 behaviour preserved)."""
    db_file = tmp_path / "auto.db"
    engine = build_engine(f"sqlite:///{db_file}")
    try:
        with sqlite3.connect(str(db_file)) as conn:
            versions = [r[0] for r in conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()]
        assert versions == [m.version for m in MIGRATIONS]
    finally:
        engine.dispose()
