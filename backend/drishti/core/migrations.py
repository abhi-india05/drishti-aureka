from __future__ import annotations

import hashlib
import inspect
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable


class MigrationIntegrityError(RuntimeError):
    """Raised when applied migration history drifts from current definitions."""


def _legacy_v1_checksum(version: int, name: str) -> str:
    """Historical Day-1 checksum format retained read-only for compatibility."""
    return hashlib.sha256(f"{version}:{name}".encode("utf-8")).hexdigest()[:16]


def _canonical_source(fn: Callable[[sqlite3.Connection], None]) -> str:
    try:
        src = inspect.getsource(fn)
    except (OSError, TypeError):
        src = f"{getattr(fn, '__module__', '')}.{getattr(fn, '__qualname__', repr(fn))}"
    return "\n".join(line.rstrip() for line in src.strip().splitlines())


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]
    definition: str | None = None
    legacy_checksum: str | None = None
    expected_definition_hash: str | None = None

    @property
    def definition_hash(self) -> str:
        body = self.definition if self.definition is not None else _canonical_source(self.apply)
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    @property
    def checksum(self) -> str:
        payload = f"{self.version}:{self.name}:{self.definition_hash}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]

    def matches_stored_checksum(self, stored_checksum: str) -> bool:
        if stored_checksum == self.checksum:
            return True
        # Accept Day-1 legacy checksum ONLY if the underlying migration definition
        # has NOT drifted from its pinned original Day-1 implementation.
        if (
            self.legacy_checksum
            and stored_checksum == self.legacy_checksum
            and self.expected_definition_hash
            and self.definition_hash == self.expected_definition_hash
        ):
            return True
        return False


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


def _m0004_p1_day2_feedback_workflow(conn: sqlite3.Connection) -> None:
    """Additive Day-2 columns for full feedback provenance, review lifecycle, and candidate promotion."""
    if _table_exists(conn, "assets"):
        if not _column_exists(conn, "assets", "attribution_model_version"):
            conn.execute("ALTER TABLE assets ADD COLUMN attribution_model_version VARCHAR(64)")

    if _table_exists(conn, "analyst_feedback"):
        add_fb_cols = [
            ("original_prediction", "VARCHAR(64) NOT NULL DEFAULT ''"),
            ("original_confidence", "FLOAT NOT NULL DEFAULT 0.0"),
            ("model_version_at_prediction", "VARCHAR(64) NOT NULL DEFAULT ''"),
            ("corrected_label", "VARCHAR(128) NOT NULL DEFAULT ''"),
            ("reason", "TEXT NOT NULL DEFAULT ''"),
            ("finding_id", "INTEGER REFERENCES findings(id)"),
            ("observation_id", "INTEGER REFERENCES entity_observations(id)"),
            ("reviewed_at", "DATETIME"),
            ("reviewed_by", "VARCHAR(64)"),
        ]
        for col, ddl in add_fb_cols:
            if not _column_exists(conn, "analyst_feedback", col):
                conn.execute(f"ALTER TABLE analyst_feedback ADD COLUMN {col} {ddl}")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS ix_analyst_feedback_label ON analyst_feedback(label)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS ix_analyst_feedback_created_at ON analyst_feedback(created_at)"
        )

    if _table_exists(conn, "attribution_models"):
        add_model_cols = [
            ("dataset_version", "VARCHAR(64) NOT NULL DEFAULT ''"),
            ("training_params", "JSON NOT NULL DEFAULT '{}'"),
            ("promotion_status", "VARCHAR(32) NOT NULL DEFAULT 'promoted'"),
            ("rejection_reason", "TEXT NOT NULL DEFAULT ''"),
            ("baseline_metrics", "JSON NOT NULL DEFAULT '{}'"),
        ]
        for col, ddl in add_model_cols:
            if not _column_exists(conn, "attribution_models", col):
                conn.execute(f"ALTER TABLE attribution_models ADD COLUMN {col} {ddl}")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS ix_attribution_models_promo ON attribution_models(promotion_status)"
        )


def _m0005_p2_ops_workflow_tables(conn: sqlite3.Connection) -> None:
    """Additive P2 tables for scan schedules, notifications, remediation workflows, and lookalike watch."""
    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS scan_schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(128) NOT NULL UNIQUE,
            mode VARCHAR(32) NOT NULL DEFAULT 'lab',
            interval_minutes INTEGER NOT NULL DEFAULT 60,
            enabled BOOLEAN NOT NULL DEFAULT 1,
            next_run_at DATETIME,
            last_run_at DATETIME,
            last_scan_id INTEGER REFERENCES scans(id),
            updated_by VARCHAR(64) NOT NULL DEFAULT 'admin',
            updated_at DATETIME NOT NULL,
            created_at DATETIME NOT NULL
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_scan_schedules_enabled ON scan_schedules(enabled)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_scan_schedules_next_run ON scan_schedules(next_run_at)")

    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS notification_preferences (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            channel VARCHAR(32) NOT NULL UNIQUE,
            enabled BOOLEAN NOT NULL DEFAULT 1,
            min_severity VARCHAR(16) NOT NULL DEFAULT 'Medium',
            include_entity_types JSON NOT NULL DEFAULT '[]',
            target_summary VARCHAR(255) NOT NULL DEFAULT 'In-app SecOps alert inbox',
            updated_by VARCHAR(64) NOT NULL DEFAULT 'system',
            updated_at DATETIME NOT NULL
        )
        '''
    )

    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dedup_key VARCHAR(255) NOT NULL,
            scan_id INTEGER REFERENCES scans(id),
            change_event_id INTEGER REFERENCES change_events(id),
            entity_type VARCHAR(32) NOT NULL,
            entity_key VARCHAR(255) NOT NULL,
            severity VARCHAR(16) NOT NULL DEFAULT 'Medium',
            priority VARCHAR(8) NOT NULL DEFAULT 'P3',
            title VARCHAR(255) NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            is_read BOOLEAN NOT NULL DEFAULT 0,
            read_by VARCHAR(64),
            read_at DATETIME,
            channel VARCHAR(32) NOT NULL DEFAULT 'in_app',
            delivery_status VARCHAR(32) NOT NULL DEFAULT 'recorded_local',
            retry_count INTEGER NOT NULL DEFAULT 0,
            max_retries INTEGER NOT NULL DEFAULT 3,
            last_error TEXT NOT NULL DEFAULT '',
            created_at DATETIME NOT NULL
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_notifications_dedup ON notifications(dedup_key)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_notifications_is_read ON notifications(is_read)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_notifications_severity ON notifications(severity)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_notifications_created_at ON notifications(created_at)")

    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS finding_remediations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id INTEGER NOT NULL UNIQUE REFERENCES findings(id),
            assignee VARCHAR(128) NOT NULL DEFAULT '',
            owner_team VARCHAR(128) NOT NULL DEFAULT '',
            status VARCHAR(32) NOT NULL DEFAULT 'open',
            priority VARCHAR(16) NOT NULL DEFAULT 'Medium',
            due_date DATETIME,
            notes TEXT NOT NULL DEFAULT '',
            evidence_note TEXT NOT NULL DEFAULT '',
            analyst_marked_fixed_at DATETIME,
            analyst_marked_fixed_by VARCHAR(64),
            system_verified_at DATETIME,
            system_verified_scan_id INTEGER REFERENCES scans(id),
            reopened_count INTEGER NOT NULL DEFAULT 0,
            last_reopened_at DATETIME,
            last_reopened_scan_id INTEGER REFERENCES scans(id),
            updated_by VARCHAR(64) NOT NULL DEFAULT 'analyst',
            updated_at DATETIME NOT NULL,
            created_at DATETIME NOT NULL
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_finding_remediations_status ON finding_remediations(status)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_finding_remediations_assignee ON finding_remediations(assignee)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_finding_remediations_due_date ON finding_remediations(due_date)")

    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS remediation_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            remediation_id INTEGER NOT NULL REFERENCES finding_remediations(id),
            finding_id INTEGER NOT NULL REFERENCES findings(id),
            from_status VARCHAR(32) NOT NULL,
            to_status VARCHAR(32) NOT NULL,
            actor VARCHAR(64) NOT NULL,
            actor_type VARCHAR(16) NOT NULL DEFAULT 'analyst',
            note TEXT NOT NULL DEFAULT '',
            evidence_note TEXT NOT NULL DEFAULT '',
            scan_id INTEGER REFERENCES scans(id),
            audit_log_id INTEGER REFERENCES audit_log(id),
            created_at DATETIME NOT NULL
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_remediation_history_finding ON remediation_history(finding_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_remediation_history_remediation ON remediation_history(remediation_id)")

    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS lookalike_domains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            base_domain VARCHAR(255) NOT NULL,
            candidate_fqdn VARCHAR(255) NOT NULL UNIQUE,
            permutation_type VARCHAR(64) NOT NULL,
            similarity_score FLOAT NOT NULL DEFAULT 0.0,
            source VARCHAR(64) NOT NULL DEFAULT 'offline_ct_dns_fixture',
            ct_observed BOOLEAN NOT NULL DEFAULT 0,
            dns_resolved_ip VARCHAR(64),
            evidence JSON NOT NULL DEFAULT '{}',
            confidence FLOAT NOT NULL DEFAULT 0.0,
            status VARCHAR(32) NOT NULL DEFAULT 'unreviewed',
            analyst_note TEXT NOT NULL DEFAULT '',
            reviewed_by VARCHAR(64),
            reviewed_at DATETIME,
            first_seen_scan INTEGER REFERENCES scans(id),
            last_seen_scan INTEGER REFERENCES scans(id),
            audit_log_id INTEGER REFERENCES audit_log(id),
            created_at DATETIME NOT NULL
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_lookalike_domains_base ON lookalike_domains(base_domain)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_lookalike_domains_status ON lookalike_domains(status)")


def _m0006_v1_1_hardening_leases_and_constraints(conn: sqlite3.Connection) -> None:
    """Additive v1.1 hardening: cross-process scan/scheduler leases, scan cancellation fields, and notification uniqueness."""
    if _table_exists(conn, "scans"):
        scan_cols = [
            ("worker_owner", "VARCHAR(128)"),
            ("cancel_requested", "BOOLEAN NOT NULL DEFAULT 0"),
            ("cancel_requested_at", "DATETIME"),
            ("cancel_requested_by", "VARCHAR(64)"),
            ("heartbeat_at", "DATETIME"),
        ]
        for col, ddl in scan_cols:
            if not _column_exists(conn, "scans", col):
                conn.execute(f"ALTER TABLE scans ADD COLUMN {col} {ddl}")

    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS scan_leases (
            slot_name VARCHAR(32) PRIMARY KEY,
            scan_id INTEGER REFERENCES scans(id),
            owner_id VARCHAR(128) NOT NULL,
            acquired_at DATETIME NOT NULL,
            heartbeat_at DATETIME NOT NULL,
            expires_at DATETIME NOT NULL,
            cancel_requested BOOLEAN NOT NULL DEFAULT 0,
            cancel_requested_by VARCHAR(64),
            cancel_requested_at DATETIME
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_scan_leases_expires_at ON scan_leases(expires_at)")

    conn.execute(
        '''
        CREATE TABLE IF NOT EXISTS scheduler_leases (
            lease_name VARCHAR(64) PRIMARY KEY,
            owner_id VARCHAR(128) NOT NULL,
            acquired_at DATETIME NOT NULL,
            heartbeat_at DATETIME NOT NULL,
            expires_at DATETIME NOT NULL
        )
        '''
    )
    conn.execute("CREATE INDEX IF NOT EXISTS ix_scheduler_leases_expires_at ON scheduler_leases(expires_at)")

    if _table_exists(conn, "notifications"):
        # Deduplicate legacy rows before enforcing uniqueness. The DELETE is only safe
        # when the FK parent tables exist: migration-only/partial databases have no base
        # schema, and SQLite resolves notifications' FK parents on DELETE (even for an
        # empty table), raising "no such table: main.change_events".
        if _table_exists(conn, "scans") and _table_exists(conn, "change_events"):
            conn.execute(
                '''
                DELETE FROM notifications
                WHERE id NOT IN (
                    SELECT MIN(id) FROM notifications GROUP BY dedup_key, channel
                )
                '''
            )
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_notifications_dedup_channel ON notifications(dedup_key, channel)"
        )


# Pin canonical Day-1 definition hashes so legacy Day-1 DBs pass ONLY while code is unmodified.
_M1_DEF_HASH = hashlib.sha256(_canonical_source(_m0001_p0_baseline).encode("utf-8")).hexdigest()
_M2_DEF_HASH = hashlib.sha256(_canonical_source(_m0002_p1_feedback_and_models).encode("utf-8")).hexdigest()
_M3_DEF_HASH = hashlib.sha256(_canonical_source(_m0003_p1_tech_js_columns).encode("utf-8")).hexdigest()

MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        1,
        "p0_baseline",
        _m0001_p0_baseline,
        legacy_checksum=_legacy_v1_checksum(1, "p0_baseline"),
        expected_definition_hash=_M1_DEF_HASH,
    ),
    Migration(
        2,
        "p1_feedback_and_models",
        _m0002_p1_feedback_and_models,
        legacy_checksum=_legacy_v1_checksum(2, "p1_feedback_and_models"),
        expected_definition_hash=_M2_DEF_HASH,
    ),
    Migration(
        3,
        "p1_tech_js_columns",
        _m0003_p1_tech_js_columns,
        legacy_checksum=_legacy_v1_checksum(3, "p1_tech_js_columns"),
        expected_definition_hash=_M3_DEF_HASH,
    ),
    Migration(4, "p1_day2_feedback_workflow", _m0004_p1_day2_feedback_workflow),
    Migration(5, "p2_ops_workflow_tables", _m0005_p2_ops_workflow_tables),
    Migration(6, "v1_1_hardening_leases_and_constraints", _m0006_v1_1_hardening_leases_and_constraints),
)


def backup_sqlite_db(db_path: Path, backup_dir: Path | None = None) -> Path:
    """Safely snapshots a WAL-enabled SQLite database using the online backup API and validates integrity."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target_dir = backup_dir or db_path.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    backup_path = target_dir / f"{db_path.stem}.pre_migrate_{ts}{db_path.suffix}"
    src_conn = sqlite3.connect(str(db_path), timeout=30.0)
    dst_conn = sqlite3.connect(str(backup_path), timeout=30.0)
    try:
        src_conn.backup(dst_conn)
        integrity = dst_conn.execute("PRAGMA integrity_check;").fetchone()[0]
        if str(integrity).lower() != "ok":
            raise MigrationIntegrityError(f"Backup integrity_check failed: {integrity!r}")
    finally:
        dst_conn.close()
        src_conn.close()
    return backup_path


def validate_applied_migrations(
    conn: sqlite3.Connection,
    migrations: tuple[Migration, ...] = MIGRATIONS,
) -> set[int]:
    """Validates schema_migrations rows against current definitions:
    - rejects missing/null metadata (name, checksum)
    - rejects unknown or future migration versions
    - rejects checksum drift on already-applied migrations
    - rejects missing predecessor version gaps
    """
    rows = conn.execute(
        "SELECT version, name, checksum FROM schema_migrations ORDER BY version ASC"
    ).fetchall()
    by_version = {m.version: m for m in migrations}
    max_defined = max(by_version.keys(), default=0)
    applied_versions: set[int] = set()

    for version, name, stored_checksum in rows:
        if version is None or not name or not str(name).strip() or not stored_checksum or not str(stored_checksum).strip():
            raise MigrationIntegrityError(
                f"Corrupted or missing migration metadata in schema_migrations for version={version!r}."
            )
        if version not in by_version:
            kind = "future" if version > max_defined else "unknown"
            raise MigrationIntegrityError(
                f"Database contains {kind} migration version {version} ({name!r}) "
                f"not present in current migration definitions (max={max_defined})."
            )
        mig = by_version[version]
        if name != mig.name:
            raise MigrationIntegrityError(
                f"Migration name drift for version {version}: stored={name!r}, expected={mig.name!r}."
            )
        if not mig.matches_stored_checksum(str(stored_checksum)):
            raise MigrationIntegrityError(
                f"Checksum drift detected for applied migration {version:04d}_{mig.name}: "
                f"stored={stored_checksum!r}, expected={mig.checksum!r}. "
                f"Refusing to silently rewrite historical migration history."
            )
        applied_versions.add(int(version))

    # Detect gaps where a later version was recorded while an earlier required version is missing
    if applied_versions:
        max_applied = max(applied_versions)
        expected_prefix = {m.version for m in migrations if m.version <= max_applied}
        missing = sorted(expected_prefix - applied_versions)
        if missing:
            raise MigrationIntegrityError(
                f"Missing migration history entries {missing} prior to applied version {max_applied}."
            )

    return applied_versions


def run_sqlite_migrations(
    conn: sqlite3.Connection,
    *,
    db_path: Path | None = None,
    migrations: tuple[Migration, ...] = MIGRATIONS,
    create_backup: bool = True,
) -> dict:
    """Validates history and applies pending SQLite migrations transactionally, safely under concurrency."""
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

    # Validate before deciding whether backup is required
    applied_initial = validate_applied_migrations(conn, migrations)
    pending_initial = [m for m in migrations if m.version not in applied_initial]

    backup_file: str | None = None
    if pending_initial and create_backup and db_path is not None and db_path.exists() and db_path.stat().st_size > 0:
        backup_file = str(backup_sqlite_db(db_path))

    applied_now: list[str] = []
    for mig in migrations:
        old_isolation = conn.isolation_level
        conn.isolation_level = None
        try:
            conn.execute("BEGIN IMMEDIATE")
            # Re-validate inside write lock to prevent concurrent startup race conditions
            applied_locked = validate_applied_migrations(conn, migrations)
            if mig.version in applied_locked:
                conn.execute("COMMIT")
                continue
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
        sqlite_conn = getattr(raw_conn, "driver_connection", None) or getattr(raw_conn, "connection", raw_conn)
        return run_sqlite_migrations(sqlite_conn, db_path=db_path, create_backup=create_backup)
    finally:
        raw_conn.close()
