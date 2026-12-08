from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import text

from drishti.core.config import Settings
from drishti.core.db import get_session_factory
from drishti.core.models import Scan
from drishti.main import app


def test_fresh_and_existing_database_survive_engine_restart(tmp_path: Path):
    database = tmp_path / "nested" / "drishti.db"
    database_url = f"sqlite:///{database}"
    first_factory = get_session_factory(database_url)

    with first_factory() as db:
        db.add(Scan(mode="fixture", status="completed", stats={"marker": "persisted"}))
        db.commit()
        assert db.execute(text("PRAGMA journal_mode")).scalar_one() == "wal"
        assert db.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
        assert db.execute(text("PRAGMA busy_timeout")).scalar_one() == 30000

    assert get_session_factory(database_url) is first_factory
    first_factory.kw["bind"].dispose()
    existing_factory = get_session_factory(database_url)

    with existing_factory() as db:
        scan = db.query(Scan).one()
        assert scan.stats == {"marker": "persisted"}
        assert db.execute(text("PRAGMA integrity_check")).scalar_one() == "ok"


def test_concurrent_database_backed_api_reads_and_write(tmp_path: Path, monkeypatch):
    database_url = f"sqlite:///{tmp_path / 'api.db'}"
    session_factory = get_session_factory(database_url)
    with session_factory() as db:
        db.add(Scan(mode="fixture", status="completed", stats={}))
        db.commit()

    import drishti.main as main_module

    monkeypatch.setattr(
        main_module,
        "get_settings",
        lambda: Settings(
            db_url=database_url,
            scope_file=tmp_path / "missing-scope.yaml",
            lab_dir=Path(__file__).resolve().parents[2] / "lab",
        ),
    )

    def override_get_db():
        with session_factory() as db:
            yield db

    app.dependency_overrides[main_module.get_db] = override_get_db
    try:
        with TestClient(app) as client:
            def read_endpoints():
                for endpoint in ("/health", "/scans", "/bench", "/audit"):
                    response = client.get(endpoint)
                    assert response.status_code == 200, (endpoint, response.text)

            with ThreadPoolExecutor(max_workers=5) as executor:
                reads = [executor.submit(read_endpoints) for _ in range(4)]
                with session_factory() as db:
                    db.add(Scan(mode="fixture", status="completed", stats={}))
                    db.commit()
                for future in reads:
                    future.result()
    finally:
        app.dependency_overrides.pop(main_module.get_db, None)
