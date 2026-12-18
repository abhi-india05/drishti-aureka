"""Work Packages D, F & G Tests: Vendor Risk History, Safe NL Exploration (SQLi Rejection), and Offline Lookalike Watch."""

from pathlib import Path
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import ThirdParty
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.main import app
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_env(tmp_path: Path, monkeypatch):
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-wp-dfg-nl-lookalike-secret-32b"
    sign_manifest(test_scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'nl_ll.db'}",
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


def test_safe_nl_query_allowlist_sqli_rejection_lookalike_review_and_vendor_history(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        with SessionLocal() as db:
            s1 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
            s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
            vendor = db.query(ThirdParty).first()
            assert vendor is not None
            vendor_id = vendor.id
            s1_id, s2_id = s1.id, s2.id

        client = TestClient(app)

        # 1. Work Package D: Vendor rationale, affected journeys, and multi-scan history
        tps = client.get("/third-parties").json()
        assert all("risk_rationale" in v and "affected_journeys" in v for v in tps)
        vh = client.get(f"/third-parties/{vendor_id}/history")
        assert vh.status_code == 200
        assert len(vh.json()["history"]) == 2
        assert client.get("/third-parties/999999/history").status_code == 404

        # 2. Work Package F: Safe NL exploration + SQL injection rejection
        schema_r = client.get("/query/schema")
        assert schema_r.status_code == 200 and "asset" in schema_r.json()["entities"]

        for unsafe_q in (
            "Show assets; DROP TABLE assets; --",
            "UNION SELECT * FROM audit_log",
            "PRAGMA table_info(assets)",
        ):
            r_bad = client.post("/query", json={"question": unsafe_q})
            assert r_bad.status_code == 422

        r_shadow = client.post("/query", json={"question": "Show shadow assets", "scan_id": s1_id})
        assert r_shadow.status_code == 200
        sb = r_shadow.json()
        assert sb["llm_used"] is False
        assert sb["parsed_query"]["entity"] == "asset"
        assert any(item["fqdn"] == "kyc-partner.demobank.test" for item in sb["items"])

        r_api = client.post("/query", json={"question": "Show undocumented APIs with no auth"})
        assert r_api.status_code == 200
        assert len(r_api.json()["items"]) >= 1
        assert all(i["documented"] is False and i["auth_type"] == "none" for i in r_api.json()["items"])

        # 3. Work Package G: Lookalikes & DNS Hygiene + analyst review + audit trail
        hyg = client.get("/lookalikes/dns-hygiene").json()
        assert hyg["lookalike_total"] >= 4
        assert len(hyg["dangling_dns_and_spf"]) >= 1
        fqdns = {ll["candidate_fqdn"] for ll in hyg["lookalikes"]}
        assert "dem0bank.test" in fqdns
        assert "unrelated-bakery.example.test" not in fqdns

        ll_id = hyg["lookalikes"][0]["id"]
        r_rev = client.patch(
            f"/lookalikes/{ll_id}/review",
            json={"status": "confirmed_threat", "note": "Reported to brand protection team"},
        )
        assert r_rev.status_code == 200 and r_rev.json()["status"] == "confirmed_threat"
        assert r_rev.json()["audit_log_id"] is not None

        with SessionLocal() as db:
            assert verify_audit_chain(db)["valid"] is True
    finally:
        app.dependency_overrides.pop(get_db, None)
