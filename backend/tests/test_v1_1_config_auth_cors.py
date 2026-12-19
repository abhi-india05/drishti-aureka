"""Drishti v1.1 WP1 & WP2 Tests: Per-App Authoritative Settings, Remote Fail-Closed Auth & Full CORS Methods."""

from pathlib import Path
from fastapi.testclient import TestClient

from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.scope_guard import sign_manifest
from drishti.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_scope(tmp_path: Path) -> tuple[Path, str]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    sc = tmp_path / "scope.yaml"
    sc.write_text((REPO_ROOT / "scope.lab.example.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    sec = "drishti-v11-wp12-test-secret-32-bytes"
    sign_manifest(sc, sec)
    return sc, sec


def test_independent_app_instances_use_isolated_authoritative_settings(tmp_path: Path):
    sc_a, sec_a = _make_scope(tmp_path / "app_a")
    sc_b, sec_b = _make_scope(tmp_path / "app_b")
    db_a = get_session_factory(f"sqlite:///{tmp_path / 'a.db'}")
    db_b = get_session_factory(f"sqlite:///{tmp_path / 'b.db'}")

    cfg_a = Settings(
        db_url=f"sqlite:///{tmp_path / 'a.db'}", scope_file=sc_a, scope_secret=sec_a,
        deployment_mode="local_dev", auth_enabled=False,
        cors_origins=("http://localhost:5173",), trusted_hosts=("localhost", "127.0.0.1", "testserver"),
    )
    cfg_b = Settings(
        db_url=f"sqlite:///{tmp_path / 'b.db'}", scope_file=sc_b, scope_secret=sec_b,
        deployment_mode="production", auth_enabled=False,
        api_keys_raw="viewer:v-user:v-secret,admin:a-user:a-secret",
        cors_origins=("https://drishti.bank.internal",), trusted_hosts=("drishti.bank.internal", "testserver"),
    )

    app_a, app_b = create_app(cfg_a), create_app(cfg_b)
    app_a.dependency_overrides[get_db] = lambda: (yield from [db_a()])
    def _ov_a():
        with db_a() as db: yield db
    def _ov_b():
        with db_b() as db: yield db
    app_a.dependency_overrides[get_db] = _ov_a
    app_b.dependency_overrides[get_db] = _ov_b

    client_a, client_b = TestClient(app_a), TestClient(app_b)
    assert client_a.get("/overview").status_code == 200
    assert cfg_b.is_remote is True and cfg_b.effective_auth_enabled is True
    assert client_b.get("/overview").status_code == 401
    assert client_b.get("/overview", headers={"Authorization": "Bearer v-secret"}).status_code == 200
    assert client_b.get("/audit", headers={"Authorization": "Bearer v-secret"}).status_code == 403
    assert client_b.get("/audit", headers={"Authorization": "Bearer a-secret"}).status_code == 200
    assert client_a.get("/overview").status_code == 200


def test_remote_deployment_without_api_keys_fails_closed_503(tmp_path: Path):
    sc, sec = _make_scope(tmp_path / "remote_nokey")
    db_f = get_session_factory(f"sqlite:///{tmp_path / 'remote.db'}")
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'remote.db'}", scope_file=sc, scope_secret=sec,
        deployment_mode="staging", auth_enabled=False, api_keys_raw="",
        cors_origins=("https://staging.bank.internal",), trusted_hosts=("staging.bank.internal", "testserver"),
    )
    remote_app = create_app(cfg)
    def _ov():
        with db_f() as db: yield db
    remote_app.dependency_overrides[get_db] = _ov
    client = TestClient(remote_app)
    assert client.get("/health").status_code == 200
    assert client.get("/overview").status_code == 503


def test_cors_preflight_allows_put_and_delete_for_allowlisted_origin_and_blocks_others(tmp_path: Path):
    sc, sec = _make_scope(tmp_path / "cors")
    db_f = get_session_factory(f"sqlite:///{tmp_path / 'cors.db'}")
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'cors.db'}", scope_file=sc, scope_secret=sec,
        deployment_mode="local_dev", auth_enabled=False,
        cors_origins=("http://localhost:5173",), trusted_hosts=("localhost", "127.0.0.1", "testserver"),
    )
    test_app = create_app(cfg)
    def _ov():
        with db_f() as db: yield db
    test_app.dependency_overrides[get_db] = _ov
    client = TestClient(test_app)

    for method, path in (("PUT", "/remediations/1"), ("PUT", "/notifications/preferences/in_app"), ("DELETE", "/schedules/1"), ("PATCH", "/notifications/1/read")):
        r_ok = client.options(path, headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": method})
        assert r_ok.status_code == 200
        assert r_ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
        assert method in (r_ok.headers.get("access-control-allow-methods") or "")
        r_bad = client.options(path, headers={"Origin": "https://evil.attacker.example", "Access-Control-Request-Method": method})
        assert r_bad.headers.get("access-control-allow-origin") is None

    assert client.put("/notifications/preferences/in_app", json={"enabled": True, "min_severity": "High", "include_entity_types": []}).status_code == 200
    r_sched = client.post("/schedules", json={"name": "CorsDelTest", "mode": "fixture", "interval_minutes": 30})
    assert r_sched.status_code == 201
    assert client.delete(f"/schedules/{r_sched.json()['id']}").status_code == 200
