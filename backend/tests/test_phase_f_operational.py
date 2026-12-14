"""Phase F Operational Readiness Tests: Health Probes, Request-ID, Structured Logging, LLM Egress & Docker Hardening."""

import json
import logging
from pathlib import Path
from fastapi.testclient import TestClient

from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.logging_config import JsonLogFormatter
from drishti.core.scope_guard import OutOfScopeError, ScopeGuard, sign_manifest
from drishti.llm.gateway import LlmGateway
from drishti.main import app

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_health_live_ready_and_request_id_header(tmp_path: Path):
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'health.db'}")

    def _override_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        client = TestClient(app)
        assert client.get("/health/live").status_code == 200

        r_ready = client.get("/health/ready", headers={"X-Request-ID": "req-test-123"})
        assert r_ready.status_code == 200
        assert r_ready.headers["x-request-id"] == "req-test-123"
        body = r_ready.json()
        assert body["status"] == "ready"
        assert body["database"]["connected"] is True
        assert body["database"]["journal_mode"] == "wal"
        assert body["database"]["foreign_keys"] is True
        assert body["database"]["schema_version"] == body["database"]["expected_schema_version"]
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_llm_gateway_blocks_host_outside_llm_allowed_hosts(tmp_path: Path):
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-phase-f-llm-egress-secret-32-bytes"
    sign_manifest(test_scope, secret)
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'llm.db'}")

    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'llm.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        llm_provider="openai_compat",
        llm_base_url="https://api.external-cloud-llm.example/v1",
        llm_allowed_hosts=("localhost", "127.0.0.1"),
    )
    with SessionLocal() as db:
        guard = ScopeGuard(test_scope, secret, db)
        gw = LlmGateway(db, cfg, guard)
        try:
            gw.llm_json("sys", "user", {"fallback": True})
            raise AssertionError("Expected OutOfScopeError for disallowed LLM host!")
        except OutOfScopeError as exc:
            assert "LLM_ALLOWED_HOSTS" in str(exc)


def test_json_log_formatter_emits_valid_json_and_dockerfile_hardened():
    fmt = JsonLogFormatter()
    rec = logging.LogRecord("drishti.test", logging.INFO, __file__, 10, "scan started", (), None)
    rec.request_id = "abc123"
    rec.scan_id = 42
    parsed = json.loads(fmt.format(rec))
    assert parsed["level"] == "INFO"
    assert parsed["request_id"] == "abc123"
    assert parsed["scan_id"] == 42

    df = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert "AS runtime" in df
    assert "useradd" in df and "drishti" in df
    assert "HEALTHCHECK" in df
    assert "COPY tests" not in df
