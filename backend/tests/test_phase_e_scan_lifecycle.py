"""Phase E Scan Lifecycle Tests: Single-Flight 409 Lock, Async 202 Polling, Cancellation & Timeout."""

import threading
import time
from pathlib import Path
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import Scan
from drishti.core.scope_guard import sign_manifest
from drishti.main import app
from drishti.stages.orchestrator import ScanTimeoutError, run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_env(tmp_path: Path, monkeypatch):
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-phase-e-lifecycle-secret-32-bytes"
    sign_manifest(test_scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'lifecycle.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
        auth_enabled=False,
    )
    SessionLocal = get_session_factory(cfg.db_url)
    monkeypatch.setattr(main_module, "get_settings", lambda: cfg)

    def _override_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return SessionLocal, cfg


def test_single_flight_rejects_overlapping_scan_with_409_and_async_202_completes(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    gate = threading.Event()
    started = threading.Event()

    def _slow_discover(ctx):
        started.set()
        gate.wait(timeout=5.0)
        return 0

    try:
        client = TestClient(app)
        with patch("drishti.stages.orchestrator.s01_discover.run", side_effect=_slow_discover):
            # Trigger async background scan -> immediate 202 Accepted
            r_async = client.post("/scans", json={"mode": "fixture", "wait": False})
            assert r_async.status_code == 202
            scan_id = r_async.json()["scan_id"]
            assert r_async.json()["status"] == "running"

            assert started.wait(timeout=3.0), "Background scan did not start in time"

            # Overlapping POST /scans must be rejected with 409 Conflict
            r_dup = client.post("/scans", json={"mode": "fixture", "wait": False})
            assert r_dup.status_code == 409
            assert r_dup.json()["error_code"] == "scan_already_running"

            # Polling GET /scans/{scan_id} shows running
            r_status = client.get(f"/scans/{scan_id}")
            assert r_status.status_code == 200
            assert r_status.json()["status"] == "running"

            # Release scan & poll until completed
            gate.set()
            final_status = None
            for _ in range(40):
                cur = client.get(f"/scans/{scan_id}").json()
                if cur["status"] != "running":
                    final_status = cur["status"]
                    break
                time.sleep(0.05)
            assert final_status == "completed"

        # Unknown / invalid scan IDs handled cleanly
        assert client.get("/scans/99999").status_code == 404
        assert client.get("/scans/0").status_code == 422
    finally:
        gate.set()
        app.dependency_overrides.pop(get_db, None)


def test_cooperative_scan_cancellation_marks_scan_cancelled(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    started = threading.Event()
    proceed = threading.Event()

    def _paused_s01(ctx):
        started.set()
        proceed.wait(timeout=5.0)
        return 0

    try:
        client = TestClient(app)
        with patch("drishti.stages.orchestrator.s01_discover.run", side_effect=_paused_s01):
            r = client.post("/scans", json={"mode": "fixture", "wait": False})
            assert r.status_code == 202
            sid = r.json()["scan_id"]
            assert started.wait(timeout=3.0)

            # Request cancellation while s01 is running
            r_cancel = client.post(f"/scans/{sid}/cancel")
            assert r_cancel.status_code == 200
            assert r_cancel.json()["status"] == "cancelling"

            proceed.set()
            final = None
            for _ in range(40):
                cur = client.get(f"/scans/{sid}").json()
                if cur["status"] != "running":
                    final = cur
                    break
                time.sleep(0.05)
            assert final is not None
            assert final["status"] == "cancelled"
            assert final["stats"]["error_code"] == "scan_cancelled"

            # Cancelling an already-cancelled scan returns 409
            assert client.post(f"/scans/{sid}/cancel").status_code == 409
    finally:
        proceed.set()
        app.dependency_overrides.pop(get_db, None)


def test_scan_timeout_marks_scan_failed_with_timeout_code(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        with SessionLocal() as db:
            with patch("drishti.stages.orchestrator.time.monotonic", side_effect=[100.0, 999.0]):
                with pytest.raises(ScanTimeoutError):
                    run_full_scan(db, mode="fixture", settings=cfg, timeout_sec=10)
        with SessionLocal() as db:
            row = db.query(Scan).one()
            assert row.status == "failed"
            assert row.stats["error_code"] == "scan_timeout"
    finally:
        app.dependency_overrides.pop(get_db, None)
