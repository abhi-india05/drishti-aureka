from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]

    @property
    def checksum(self) -> str:
        return hashlib.sha256(f"{self.version}:{self.name}".encode("utf-8")).hexdigest()[:16]


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    if not _table_exists(conn, table):
        return False
    cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    return column in cols


def _m0001_p0_baseline(conn: sqlite3.Connection) -> None:
    """Records P0 baseline presence without mutating any existing P0 table."""
    return None


def _m0002_p1_feedback_and_models(conn: sqlite3.Connection) -> None:
    """Additive P1 tables for analyst feedback provenance and JSON attribution models."""
    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS analyst_feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject_type VARCHAR(32) NOT NULL DEFAULT 'asset',
            subject_id INTEGER NOT NULL,
            entity_key VARCHAR(255) NOT NULL,
            label VARCHAR(32) NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            reviewer VARCHAR(64) NOT NULL DEFAULT 'analyst',
            status VARCHAR(32) NOT NULL DEFAULT 'approved',
            scan_id INTEGER REFERENCES scans(id),
            feature_snapshot JSON NOT NULL DEFAULT '[]',
            audit_log_id INTEGER REFERENCES audit_log(id),
            created_at DATETIME NOT NULL
        )
        '''
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS ix_analyst_feedback_subject ON analyst_feedback(subject_type, subject_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS ix_analyst_feedback_status ON analyst_feedback(status)"
    )
    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS attribution_models (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            version_tag VARCHAR(64) NOT NULL UNIQUE,
            trained_at DATETIME NOT NULL,
            base_synthetic_count INTEGER NOT NULL DEFAULT 0,
            feedback_row_count INTEGER NOT NULL DEFAULT 0,
            feedback_ids JSON NOT NULL DEFAULT '[]',
            cv_strategy VARCHAR(64) NOT NULL DEFAULT 'StratifiedGroupKFold',
            metrics JSON NOT NULL DEFAULT '{}',
            threshold FLOAT NOT NULL DEFAULT 0.65,
            artifact_json JSON NOT NULL DEFAULT '{}',
            is_active BOOLEAN NOT NULL DEFAULT 0,
            audit_log_id INTEGER REFERENCES audit_log(id)
        )
        '''
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS ix_attribution_models_active ON attribution_models(is_active)"
    )


def _m0003_p1_tech_js_columns(conn: sqlite3.Connection) -> None:
    """Additive nullable columns on technologies for static JS library fingerprinting."""
    if _table_exists(conn, "technologies"):
        if not _column_exists(conn, "technologies", "source_url"):
            conn.execute("ALTER TABLE technologies ADD COLUMN source_url VARCHAR(512)")
        if not _column_exists(conn, "technologies", "fingerprint_method"):
            conn.execute("ALTER TABLE technologies ADD COLUMN fingerprint_method VARCHAR(64)")


MIGRATIONS: tuple[Migration, ...] = (
    Migration(1, "p0_baseline", _m0001_p0_baseline),
    Migration(2, "p1_feedback_and_models", _m0002_p1_feedback_and_models),
    Migration(3, "p1_tech_js_columns", _m0003_p1_tech_js_columns),
)


def backup_sqlite_db(db_path: Path, backup_dir: Path | None = None) -> Path:
    """Safely snapshots a WAL-enabled SQLite database using the online backup API."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target_dir = backup_dir or db_path.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    backup_path = target_dir / f"{db_path.stem}.pre_migrate_{ts}{db_path.suffix}"
    src_conn = sqlite3.connect(str(db_path), timeout=30.0)
    dst_conn = sqlite3.connect(str(backup_path), timeout=30.0)
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()
    return backup_path


def run_sqlite_migrations(
    conn: sqlite3.Connection,
    *,
    db_path: Path | None = None,
    migrations: tuple[Migration, ...] = MIGRATIONS,
    create_backup: bool = True,
) -> dict:
    """Applies pending SQLite migrations transactionally and idempotently."""
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=30000;")
    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name VARCHAR(128) NOT NULL,
            checksum VARCHAR(64) NOT NULL,
            applied_at DATETIME NOT NULL
        )
        '''
    )
    conn.commit()

    applied = {
        row[0] for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
    }
    pending = [m for m in migrations if m.version not in applied]

    backup_file: str | None = None
    if pending and create_backup and db_path is not None and db_path.exists() and db_path.stat().st_size > 0:
        backup_file = str(backup_sqlite_db(db_path))

    applied_now: list[str] = []
    for mig in pending:
        # Use explicit transaction so any error rolls back cleanly without partial schema state.
        old_isolation = conn.isolation_level
        conn.isolation_level = None
        try:
            conn.execute("BEGIN IMMEDIATE")
            mig.apply(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)",
                (mig.version, mig.name, mig.checksum, datetime.now(timezone.utc).isoformat()),
            )
            conn.execute("COMMIT")
            applied_now.append(f"{mig.version:04d}_{mig.name}")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.isolation_level = old_isolation

    current_version = conn.execute(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations"
    ).fetchone()[0]
    return {
        "applied": applied_now,
        "current_version": int(current_version),
        "backup_file": backup_file,
    }


def run_migrations_for_engine(engine, *, create_backup: bool = True) -> dict:
    """Runs pending SQLite migrations using a SQLAlchemy Engine."""
    if engine.url.get_backend_name() != "sqlite":
        return {"applied": [], "current_version": 0, "backup_file": None}

    db_file = engine.url.database
    db_path = Path(db_file).expanduser().resolve() if db_file and db_file != ":memory:" else None

    raw_conn = engine.raw_connection()
    try:
        # SQLAlchemy DBAPI proxy wraps sqlite3.Connection under .driver_connection / .connection
        sqlite_conn = getattr(raw_conn, "driver_connection", None) or getattr(raw_conn, "connection", raw_conn)
        return run_sqlite_migrations(sqlite_conn, db_path=db_path, create_backup=create_backup)
    finally:
        raw_conn.close()
