"""Phase D Security Hardening Tests: RBAC, Strict CORS, TrustedHost, PRD Floors, OutOfScope 403 & Concurrent Audit Chain."""

import hashlib
import threading
from pathlib import Path
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.audit_helper import append_audit_event
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import Asset, Scan
from drishti.core.scope_guard import OutOfScopeError, sign_manifest, verify_audit_chain
from drishti.main import create_app
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _setup_secured_app(tmp_path: Path, monkeypatch, *, auth_enabled: bool = True, api_keys: str = ""):
    tmp_path.mkdir(parents=True, exist_ok=True)
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-phase-d-security-secret-32-bytes"
    sign_manifest(test_scope, secret)

    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'sec.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
        auth_enabled=auth_enabled,
        api_keys_raw=api_keys,
        cors_origins=("http://localhost:5173",),
        trusted_hosts=("localhost", "127.0.0.1", "testserver"),
    )
    SessionLocal = get_session_factory(cfg.db_url)
    monkeypatch.setattr(main_module, "get_settings", lambda: cfg)

    sec_app = create_app(cfg)

    def _override_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    sec_app.dependency_overrides[get_db] = _override_db
    return sec_app, SessionLocal, cfg


def test_rbac_auth_fail_closed_roles_and_server_derived_reviewer(tmp_path: Path, monkeypatch):
    # 1. Fail-closed when auth_enabled=True with no configured keys -> 503
    app_nokey, _, _ = _setup_secured_app(tmp_path / "nokey", monkeypatch, auth_enabled=True, api_keys="")
    c_nokey = TestClient(app_nokey)
    assert c_nokey.get("/health").status_code == 200  # health remains public
    assert c_nokey.get("/overview").status_code == 503

    # 2. Full 4-role RBAC matrix including sha256-hashed admin key
    admin_secret = "admin-super-secret-token-xyz"
    admin_hash = "sha256:" + hashlib.sha256(admin_secret.encode("utf-8")).hexdigest()
    keys = f"viewer:bob-view:view-tok,analyst:alice-analyst:analyst-tok,lead_analyst:carol-lead:lead-tok,admin:dave-admin:{admin_hash}"

    sec_app, SessionLocal, cfg = _setup_secured_app(tmp_path / "rbac", monkeypatch, auth_enabled=True, api_keys=keys)
    with SessionLocal() as db:
        run_full_scan(db, mode="fixture", settings=cfg)
        kyc = db.query(Asset).filter_by(fqdn="kyc-partner.demobank.test").one()
        kyc_id = kyc.id

    client = TestClient(sec_app)

    # Unauthenticated -> 401 on protected routes, 200 on /health*
    assert client.get("/health").status_code == 200
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").status_code == 200
    assert client.get("/overview").status_code == 401
    assert client.get("/audit").status_code == 401
    assert client.post("/feedback", json={"asset_id": kyc_id, "label": "confirmed"}).status_code == 401

    # Invalid token -> 401
    assert client.get("/overview", headers={"Authorization": "Bearer wrong-token"}).status_code == 401

    # Viewer can read /overview, /board-brief, /assets, but CANNOT submit feedback (403) or view /audit (403)
    h_view = {"Authorization": "Bearer view-tok"}
    assert client.get("/overview", headers=h_view).status_code == 200
    assert client.get("/board-brief", headers=h_view).status_code == 200
    assert client.post("/feedback", headers=h_view, json={"asset_id": kyc_id, "label": "confirmed"}).status_code == 403
    assert client.get("/audit", headers=h_view).status_code == 403

    # Analyst can submit feedback (via X-API-Key), server overrides spoofed reviewer -> 'alice-analyst', cannot approve review (403)
    h_analyst = {"X-API-Key": "analyst-tok"}
    r_fb = client.post(
        "/feedback",
        headers=h_analyst,
        json={"asset_id": kyc_id, "label": "confirmed", "reviewer": "spoofed-ciso", "note": "Verified"},
    )
    assert r_fb.status_code == 201
    fb = r_fb.json()
    assert fb["reviewer"] == "alice-analyst"  # SEC-10 fixed!
    assert client.patch(f"/feedback/{fb['id']}/review", headers=h_analyst, json={"status": "approved"}).status_code == 403

    # Lead analyst can approve review (server overrides reviewer -> 'carol-lead'), cannot trigger /scans (403)
    h_lead = {"Authorization": "Bearer lead-tok"}
    r_rev = client.patch(
        f"/feedback/{fb['id']}/review",
        headers=h_lead,
        json={"status": "approved", "reviewer": "spoofed-lead"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["reviewed_by"] == "carol-lead"
    assert client.post("/scans", headers=h_lead, json={"mode": "fixture"}).status_code == 403

    # Admin (verified via sha256 hashed key) can access /audit & trigger /scans
    h_admin = {"Authorization": f"Bearer {admin_secret}"}
    assert client.get("/audit", headers=h_admin).status_code == 200


def test_strict_cors_allowlist_trusted_host_and_retrain_prd_floor_enforcement(tmp_path: Path, monkeypatch):
    sec_app, _, _ = _setup_secured_app(tmp_path, monkeypatch, auth_enabled=False)
    client = TestClient(sec_app)

    # Allowed origin receives exact Access-Control-Allow-Origin (never '*')
    r_ok = client.options(
        "/overview",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"},
    )
    assert r_ok.headers.get("access-control-allow-origin") == "http://localhost:5173"

    # Untrusted external origin receives NO Access-Control-Allow-Origin header (SEC-02 fixed)
    r_bad = client.options(
        "/overview",
        headers={"Origin": "https://evil-attacker.example", "Access-Control-Request-Method": "GET"},
    )
    assert r_bad.headers.get("access-control-allow-origin") is None

    # Untrusted Host header rejected by TrustedHostMiddleware (400)
    r_host = client.get("/health", headers={"Host": "evil.attacker.com"})
    assert r_host.status_code == 400

    # RetrainRequest rejects weakening PRD thresholds (SEC-11 fixed: min_f1 < 0.90 or max_ece > 0.10 -> 422)
    assert client.post("/models/attribution/retrain", json={"min_f1": 0.0}).status_code == 422
    assert client.post("/models/attribution/retrain", json={"min_f1": 0.89}).status_code == 422
    assert client.post("/models/attribution/retrain", json={"max_ece": 0.50}).status_code == 422

    # OutOfScopeError mapped cleanly to HTTP 403 via centralized handler (SEC-07)
    monkeypatch.setattr(main_module, "run_full_scan", lambda *a, **kw: (_ for _ in ()).throw(OutOfScopeError("Blocked target")))
    r_oos = client.post("/scans", json={"mode": "fixture"})
    assert r_oos.status_code == 403
    assert r_oos.json()["error_code"] == "out_of_scope"
    assert r_oos.headers.get("x-request-id")


def test_concurrent_audit_log_writes_preserve_cryptographic_hash_chain(tmp_path: Path):
    """20-thread concurrent AuditLog write stress test verifying SEC-03 fix."""
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'audit_race.db'}")
    errors: list[Exception] = []

    def _worker(tid: int):
        try:
            with SessionLocal() as db:
                for step in range(10):
                    append_audit_event(
                        db,
                        action="concurrent_probe",
                        target=f"host-{tid}-{step}.demobank.test",
                        technique="passive",
                        allowed=True,
                        reason=f"t={tid},s={step}",
                        commit=True,
                    )
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    with SessionLocal() as db:
        chain = verify_audit_chain(db)
        assert chain["valid"] is True, f"Audit chain broken: {chain}"
        assert chain["entries"] == 200
