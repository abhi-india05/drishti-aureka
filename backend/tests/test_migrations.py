import shutil
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
import pytest
from drishti.core.db import build_engine, get_session_factory
from drishti.core.migrations import (
    MIGRATIONS,
    Migration,
    MigrationIntegrityError,
    _legacy_v1_checksum,
    run_migrations_for_engine,
    run_sqlite_migrations,
)
from drishti.core.models import Scan
from drishti.core.scope_guard import verify_audit_chain

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_fresh_database_bootstrap_and_idempotent_migrations(tmp_path: Path):
    db_file = tmp_path / "fresh.db"
    engine = build_engine(f"sqlite:///{db_file}")
    try:
        with sqlite3.connect(str(db_file)) as conn:
            jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            assert jm.lower() == "wal"
            versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
            assert versions == [m.version for m in MIGRATIONS]
            tech_cols = {r[1] for r in conn.execute("PRAGMA table_info(technologies)").fetchall()}
            assert {"source_url", "fingerprint_method"}.issubset(tech_cols)
            asset_cols = {r[1] for r in conn.execute("PRAGMA table_info(assets)").fetchall()}
            assert "attribution_model_version" in asset_cols
            fb_cols = {r[1] for r in conn.execute("PRAGMA table_info(analyst_feedback)").fetchall()}
            assert {"original_prediction", "corrected_label", "reason", "finding_id", "observation_id"}.issubset(fb_cols)
            # Re-running migrations is strictly idempotent
            res = run_sqlite_migrations(conn, db_path=db_file, create_backup=False)
            assert res["applied"] == []
            assert res["current_version"] == MIGRATIONS[-1].version
    finally:
        engine.dispose()


def test_p0_database_upgrade_preserves_history_backup_and_audit_chain(tmp_path: Path):
    db_file = tmp_path / "p0_copy.db"
    repo_db = REPO_ROOT / "data" / "drishti.db"
    if repo_db.exists():
        shutil.copy2(repo_db, db_file)
        with sqlite3.connect(str(db_file)) as conn:
            pre_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            pre_obs = conn.execute("SELECT COUNT(*) FROM entity_observations").fetchone()[0]
            pre_audit = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

        # Build engine with apply_migrations=True: backup must run BEFORE any P1 DDL
        engine = build_engine(f"sqlite:///{db_file}", apply_migrations=True)
        try:
            backups = list(tmp_path.glob("p0_copy.pre_migrate_*.db"))
            assert len(backups) == 1
            with sqlite3.connect(str(backups[0])) as bconn:
                assert bconn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
                btables = {r[0] for r in bconn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                assert "analyst_feedback" not in btables
                assert bconn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == pre_scans

            with sqlite3.connect(str(db_file)) as conn:
                assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == pre_scans
                assert conn.execute("SELECT COUNT(*) FROM entity_observations").fetchone()[0] == pre_obs
                assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == pre_audit
                versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
                assert versions == [m.version for m in MIGRATIONS]
        finally:
            engine.dispose()

        SessionLocal = get_session_factory(f"sqlite:///{db_file}")
        with SessionLocal() as db:
            chain = verify_audit_chain(db)
            assert chain["valid"] is True
            assert chain["entries"] == pre_audit
    else:
        with sqlite3.connect(str(db_file)) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, mode TEXT, status TEXT, started_at DATETIME, finished_at DATETIME, stats JSON)")
            conn.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY, ts DATETIME, action TEXT, target TEXT, technique TEXT, allowed BOOLEAN, reason TEXT, prev_hash TEXT, row_hash TEXT)")
            conn.execute("CREATE TABLE assets (id INTEGER PRIMARY KEY, fqdn TEXT)")
            conn.execute("CREATE TABLE technologies (id INTEGER PRIMARY KEY, asset_id INTEGER, product TEXT)")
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


def test_checksum_validation_detects_modified_migration_definition(tmp_path: Path):
    db_file = tmp_path / "drift.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        def _v1(c: sqlite3.Connection) -> None:
            c.execute("CREATE TABLE demo_t (id INTEGER PRIMARY KEY)")
        m_orig = (Migration(1, "init_demo", _v1),)
        # Apply and verify correct checksum passes on repeat
        assert run_sqlite_migrations(conn, db_path=db_file, migrations=m_orig, create_backup=False)["applied"] == ["0001_init_demo"]
        assert run_sqlite_migrations(conn, db_path=db_file, migrations=m_orig, create_backup=False)["applied"] == []

        # Modified migration definition must raise MigrationIntegrityError
        def _v1_modified(c: sqlite3.Connection) -> None:
            c.execute("CREATE TABLE demo_t (id INTEGER PRIMARY KEY, extra TEXT)")
        m_drifted = (Migration(1, "init_demo", _v1_modified),)
        with pytest.raises(MigrationIntegrityError, match="Checksum drift"):
            run_sqlite_migrations(conn, db_path=db_file, migrations=m_drifted, create_backup=False)


def test_missing_metadata_and_version_gap_rejected(tmp_path: Path):
    db_file = tmp_path / "metadata.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        run_sqlite_migrations(conn, db_path=db_file, create_backup=False)
        conn.execute("UPDATE schema_migrations SET checksum='' WHERE version=1")
        conn.commit()
        with pytest.raises(MigrationIntegrityError, match="missing migration metadata"):
            run_sqlite_migrations(conn, db_path=db_file, create_backup=False)

    gap_file = tmp_path / "gap.db"
    with sqlite3.connect(str(gap_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        run_sqlite_migrations(conn, db_path=gap_file, create_backup=False)
        conn.execute("DELETE FROM schema_migrations WHERE version=2")
        conn.commit()
        with pytest.raises(MigrationIntegrityError, match="Missing migration history entries"):
            run_sqlite_migrations(conn, db_path=gap_file, create_backup=False)


def test_unknown_future_migration_version_rejected(tmp_path: Path):
    db_file = tmp_path / "future.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        run_sqlite_migrations(conn, db_path=db_file, create_backup=False)
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (99, 'future_schema', 'abc123', ?)",
            (datetime.now(timezone.utc).isoformat(),),
        )
        conn.commit()
        with pytest.raises(MigrationIntegrityError, match="future migration version 99"):
            run_sqlite_migrations(conn, db_path=db_file, create_backup=False)


def test_legacy_day1_volume_upgrades_to_v4_without_rewriting_history(tmp_path: Path):
    db_file = tmp_path / "day1_vol.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, mode TEXT)")
        conn.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE assets (id INTEGER PRIMARY KEY, fqdn TEXT)")
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE entity_observations (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE technologies (id INTEGER PRIMARY KEY, source_url TEXT, fingerprint_method TEXT)")
        conn.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name VARCHAR(128) NOT NULL, checksum VARCHAR(64) NOT NULL, applied_at DATETIME NOT NULL)")
        for v, nm in [(1, "p0_baseline"), (2, "p1_feedback_and_models"), (3, "p1_tech_js_columns")]:
            conn.execute(
                "INSERT INTO schema_migrations VALUES (?, ?, ?, ?)",
                (v, nm, _legacy_v1_checksum(v, nm), datetime.now(timezone.utc).isoformat()),
            )
        MIGRATIONS[1].apply(conn)
        conn.commit()

        res = run_sqlite_migrations(conn, db_path=db_file, create_backup=True)
        assert res["applied"] == [
            "0004_p1_day2_feedback_workflow",
            "0005_p2_ops_workflow_tables",
            "0006_v1_1_hardening_leases_and_constraints",
            "0007_v1_2_threat_intelligence_foundation",
            "0008_v1_3_sbom_and_integrations",
        ]
        assert res["current_version"] == MIGRATIONS[-1].version
        # Historical checksum is preserved verbatim (never silently rewritten)
        stored_v1 = conn.execute("SELECT checksum FROM schema_migrations WHERE version=1").fetchone()[0]
        assert stored_v1 == _legacy_v1_checksum(1, "p0_baseline")


def test_concurrent_migration_startup_is_race_free(tmp_path: Path):
    db_file = tmp_path / "race.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE assets (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE entity_observations (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE technologies (id INTEGER PRIMARY KEY)")
        conn.commit()

    errors: list[Exception] = []
    applied_lists: list[list[str]] = []

    def worker():
        try:
            with sqlite3.connect(str(db_file), timeout=30.0) as c:
                r = run_sqlite_migrations(c, db_path=db_file, create_backup=False)
                applied_lists.append(r["applied"])
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert sum(len(a) for a in applied_lists) == len(MIGRATIONS)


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
    db_file = tmp_path / "cli_target.db"
    engine = build_engine(f"sqlite:///{db_file}", apply_migrations=False)
    try:
        with sqlite3.connect(str(db_file)) as conn:
            assert conn.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
            ).fetchone()[0] == 0
            conn.execute(
                "INSERT INTO scans (mode, status, stats, started_at) VALUES ('fixture', 'completed', '{}', '2026-01-01 00:00:00')"
            )
            conn.commit()

        res = run_migrations_for_engine(engine, create_backup=True)
        assert res["applied"] == [f"{m.version:04d}_{m.name}" for m in MIGRATIONS]
        assert res["current_version"] == MIGRATIONS[-1].version
        assert res["backup_file"] is not None
        assert Path(res["backup_file"]).exists()

        again = run_migrations_for_engine(engine, create_backup=True)
        assert again["applied"] == []
        assert again["backup_file"] is None
    finally:
        engine.dispose()


def test_default_engine_build_still_applies_migrations(tmp_path: Path):
    db_file = tmp_path / "auto.db"
    engine = build_engine(f"sqlite:///{db_file}")
    try:
        with sqlite3.connect(str(db_file)) as conn:
            versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
        assert versions == [m.version for m in MIGRATIONS]
    finally:
        engine.dispose()


def test_migration_v5_creates_p2_operational_tables_with_foreign_keys(tmp_path: Path):
    db_file = tmp_path / "p2_v5.db"
    engine = build_engine(f"sqlite:///{db_file}")
    try:
        with sqlite3.connect(str(db_file)) as conn:
            conn.execute("PRAGMA foreign_keys=ON;")
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            assert {
                "scan_schedules",
                "notification_preferences",
                "notifications",
                "finding_remediations",
                "remediation_history",
                "lookalike_domains",
            }.issubset(tables)
            # Foreign key integrity enforced on finding_remediations -> findings(id)
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO finding_remediations (finding_id, status, updated_at, created_at) "
                    "VALUES (999999, 'open', '2026-12-15T00:00:00Z', '2026-12-15T00:00:00Z')"
                )
    finally:
        engine.dispose()
