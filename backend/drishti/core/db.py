from collections.abc import Generator
from functools import lru_cache
from pathlib import Path
from sqlalchemy import create_engine, event, inspect as sa_inspect
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker
from drishti.core.config import get_settings
from drishti.core.migrations import run_migrations_for_engine
from drishti.core.models import Base


def build_engine(db_url: str | None = None, *, apply_migrations: bool = True):
    url = db_url or get_settings().db_url
    parsed_url = make_url(url)
    connect_args = {}
    is_sqlite = parsed_url.get_backend_name() == "sqlite"
    if is_sqlite:
        db_file = parsed_url.database
        if db_file and db_file != ":memory:":
            Path(db_file).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        connect_args = {"check_same_thread": False, "timeout": 30}
    engine = create_engine(url, connect_args=connect_args)

    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn, _):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA busy_timeout=30000;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.close()

        with engine.connect() as connection:
            journal_mode = connection.exec_driver_sql("PRAGMA journal_mode=WAL;").scalar_one()
            if parsed_url.database != ":memory:" and journal_mode.lower() != "wal":
                raise RuntimeError(f"SQLite WAL mode unavailable (got {journal_mode!r}).")

        existing_tables = set(sa_inspect(engine).get_table_names())
        is_existing_db = bool(existing_tables & {"scans", "audit_log", "assets", "schema_migrations"})

        if is_existing_db:
            # Existing P0/P1 database: run versioned migrations (with pre-migration online backup)
            # BEFORE any create_all() call so schema changes never bypass backups.
            if apply_migrations:
                run_migrations_for_engine(engine, create_backup=True)
                Base.metadata.create_all(engine)
        else:
            # Fresh empty database: bootstrap base schema, then record migrations.
            Base.metadata.create_all(engine)
            if apply_migrations:
                run_migrations_for_engine(engine, create_backup=False)
    else:
        Base.metadata.create_all(engine)

    return engine


@lru_cache(maxsize=16)
def _session_factory_for_url(db_url: str):
    engine = build_engine(db_url)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_session_factory(db_url: str | None = None):
    return _session_factory_for_url(db_url or get_settings().db_url)


def get_db() -> Generator[Session, None, None]:
    SessionLocal = get_session_factory()
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
