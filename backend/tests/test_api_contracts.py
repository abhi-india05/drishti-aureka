"""API Contract Characterization Suite (Phase A — Task 1).

Locks down the exact HTTP method/path registration, status codes, response shapes,
query/body validation, error semantics, and historical scan contracts for all 23
existing FastAPI endpoints before Phase B router extraction.

Documented contract ambiguities observed in the existing baseline (preserved as-is):
1. GET /third-parties/{vendor_id}/blast-radius for an unknown vendor_id returns HTTP 200
   with empty affected_assets/affected_journeys and total_risk_at_stake=0.0 (not 404).
2. GET /evidence/{subject_type}/{subject_id} for an unknown subject returns HTTP 200
   with [] (not 404).
3. GET /bench when no completed scan exists returns HTTP 200 with {"error": "..."} (not 404).
4. POST /scans executes synchronously and returns HTTP 200 with {scan_id, mode, status, stats}.
"""

from pathlib import Path
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import Asset, Finding, Scan, ThirdParty
from drishti.core.scope_guard import sign_manifest
from drishti.main import app
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]

EXPECTED_ROUTES = {
    ("GET", "/health"),
    ("GET", "/health/live"),
    ("GET", "/health/ready"),
    ("POST", "/scans"),
    ("GET", "/scans"),
    ("GET", "/scans/{scan_id}"),
    ("POST", "/scans/{scan_id}/cancel"),
    ("GET", "/overview"),
    ("GET", "/assets"),
    ("GET", "/infrastructure"),
    ("GET", "/technologies"),
    ("POST", "/feedback"),
    ("PATCH", "/feedback/{feedback_id}/review"),
    ("GET", "/feedback"),
    ("GET", "/assets/{asset_id}/feedback"),
    ("POST", "/models/attribution/retrain"),
    ("GET", "/models/attribution"),
    ("GET", "/apis"),
    ("GET", "/changes"),
    ("GET", "/vulnerabilities"),
    ("GET", "/third-parties"),
    ("GET", "/third-parties/{vendor_id}/blast-radius"),
    ("GET", "/graph"),
    ("GET", "/evidence/{subject_type}/{subject_id}"),
    ("GET", "/board-brief"),
    ("GET", "/bench"),
    ("GET", "/audit"),
    ("GET", "/scans/compare"),
    ("GET", "/schedules"),
    ("POST", "/schedules"),
    ("PATCH", "/schedules/{schedule_id}"),
    ("DELETE", "/schedules/{schedule_id}"),
    ("POST", "/schedules/{schedule_id}/trigger"),
    ("GET", "/notifications"),
    ("POST", "/notifications/read-all"),
    ("GET", "/notifications/preferences"),
    ("PUT", "/notifications/preferences/{channel}"),
    ("PATCH", "/notifications/{notification_id}/read"),
    ("POST", "/notifications/{notification_id}/retry"),
    ("GET", "/remediations"),
    ("GET", "/remediations/summary"),
    ("GET", "/remediations/{finding_id}"),
    ("PUT", "/remediations/{finding_id}"),
    ("GET", "/remediations/{finding_id}/history"),
    ("GET", "/third-parties/{vendor_id}/history"),
    ("GET", "/lookalikes"),
    ("GET", "/lookalikes/dns-hygiene"),
    ("PATCH", "/lookalikes/{lookalike_id}/review"),
    ("GET", "/query/schema"),
    ("POST", "/query"),
    ("GET", "/threat-intel/overview"),
    ("GET", "/threat-intel/indicators"),
    ("GET", "/threat-intel/kev"),
    ("GET", "/threat-intel/matches"),
    ("PATCH", "/threat-intel/matches/{match_id}/review"),
    ("GET", "/threat-intel/feeds"),
    ("GET", "/threat-intel/feeds/runs"),
    ("POST", "/threat-intel/feeds/sync"),
    ("PATCH", "/threat-intel/feeds/{source_key}"),
    ("POST", "/threat-intel/correlate"),
    ("GET", "/operations/health"),
    ("GET", "/assets/{asset_id}/history"),
    ("GET", "/sbom"),
    ("POST", "/sbom/ingest"),
    ("POST", "/sbom/ingest-demo"),
    ("GET", "/sbom/blast-radius/{component_id}"),
    ("GET", "/integrations"),
    ("GET", "/integrations/deliveries"),
    ("POST", "/integrations/deliveries/{log_id}/retry"),
    ("PATCH", "/integrations/{connector_key}"),
    ("POST", "/integrations/{connector_key}/test"),
    ("GET", "/auth/me"),
    ("GET", "/scans/{scan_id}/progress"),
    ("GET", "/scope/status"),
    ("POST", "/scope/validate"),
}


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch):
    """Provides an isolated disposable SQLite DB, signed temp lab scope, and TestClient."""
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    test_secret = "drishti-phase-a-contract-test-secret-32b"
    sign_manifest(test_scope, test_secret)

    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'contracts.db'}",
        scope_file=test_scope,
        scope_secret=test_secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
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
    try:
        with TestClient(app) as client:
            yield {"client": client, "SessionLocal": SessionLocal, "cfg": cfg}
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_all_23_routes_registered_with_exact_methods_and_paths():
    registered = set()
    for route in app.routes:
        path = getattr(route, "path", None)
        methods = getattr(route, "methods", None) or set()
        if not path or path in ("/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"):
            continue
        for m in methods:
            if m in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                registered.add((m, path))
    assert registered == EXPECTED_ROUTES


def test_empty_database_contracts(isolated_env):
    client = isolated_env["client"]

    # 1. GET /health
    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json() == {"status": "ok", "service": "drishti-api"}

    # 2. GET /scans
    assert client.get("/scans").status_code == 200
    assert client.get("/scans").json() == []
    assert client.get("/scans", params={"order": "sideways"}).status_code == 422

    # 3. GET /overview (empty state)
    r_ov = client.get("/overview")
    assert r_ov.status_code == 200
    assert r_ov.json()["empty"] is True

    # 4. GET /board-brief (empty state)
    r_bb = client.get("/board-brief")
    assert r_bb.status_code == 200
    assert r_bb.json()["empty"] is True
    assert "regulatory_disclaimer" in r_bb.json()

    # 5. GET /bench (documented ambiguity: returns 200 with error key when no scans exist)
    r_bench = client.get("/bench")
    assert r_bench.status_code == 200
    assert "error" in r_bench.json()

    # 6. GET /changes (empty)
    assert client.get("/changes").status_code == 200
    assert client.get("/changes").json() == []

    # 7. GET /audit (redacted manifest + empty valid chain)
    r_aud = client.get("/audit")
    assert r_aud.status_code == 200
    aud = r_aud.json()
    assert set(aud.keys()) == {"scope_manifest", "audit_chain", "logs"}
    assert aud["audit_chain"]["valid"] is True
    assert "<hmac-sha256-verified>" in aud["scope_manifest"]
    assert isolated_env["cfg"].scope_secret not in aud["scope_manifest"]


def test_post_scans_mode_validation_and_contract(isolated_env):
    client = isolated_env["client"]
    cfg = isolated_env["cfg"]

    # Invalid mode values must return HTTP 422 and never invoke run_full_scan
    with patch.object(main_module, "run_full_scan") as mock_scan:
        for bad_payload in (
            {"mode": "invalid"},
            {"mode": ""},
            {"mode": "LAB"},
            {"mode": "active"},
            {"mode": 123},
        ):
            r = client.post("/scans", json=bad_payload)
            assert r.status_code == 422, f"Expected 422 for {bad_payload!r}, got {r.status_code}"
        mock_scan.assert_not_called()

    # All three valid modes (default 'lab', explicit 'lab', 'passive_live', 'fixture') accepted
    for payload, expected_mode in (
        ({}, "lab"),
        ({"mode": "lab"}, "lab"),
        ({"mode": "passive_live"}, "passive_live"),
        ({"mode": "fixture", "fixture_extra_forgotten": True}, "fixture"),
    ):
        fake_scan = Scan(id=77, mode=expected_mode, status="completed", stats={"total_risk": 10.0})
        with patch.object(main_module, "run_full_scan", return_value=fake_scan) as mock_scan:
            r = client.post("/scans", json=payload)
            assert r.status_code == 200
            body = r.json()
            assert body == {"scan_id": 77, "mode": expected_mode, "status": "completed", "stats": {"total_risk": 10.0}}
            mock_scan.assert_called_once()
            _, kwargs = mock_scan.call_args
            assert kwargs["mode"] == expected_mode

    # Real offline fixture scan through POST /scans works end-to-end
    with patch.object(main_module, "run_full_scan", wraps=lambda db, mode, fixture_extra_forgotten: run_full_scan(db, mode=mode, settings=cfg, fixture_extra_forgotten=fixture_extra_forgotten)):
        r_live = client.post("/scans", json={"mode": "fixture"})
        assert r_live.status_code == 200
        data = r_live.json()
        assert isinstance(data["scan_id"], int) and data["status"] == "completed" and data["mode"] == "fixture"


def test_full_23_endpoint_contracts_populated_and_error_semantics(isolated_env):
    client = isolated_env["client"]
    SessionLocal = isolated_env["SessionLocal"]
    cfg = isolated_env["cfg"]

    with SessionLocal() as db:
        s1 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
        s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
        s_failed = Scan(mode="lab", status="failed", stats={"error": "simulated"})
        db.add(s_failed)
        db.commit()
        s1_id, s2_id, s_failed_id = s1.id, s2.id, s_failed.id

        kyc_asset = db.query(Asset).filter_by(fqdn="kyc-partner.demobank.test").one()
        www_asset = db.query(Asset).filter_by(fqdn="www.demobank.test").one()
        www_finding = db.query(Finding).filter_by(asset_id=www_asset.id).first()
        vendor = db.query(ThirdParty).first()
        kyc_id, www_id = kyc_asset.id, www_asset.id
        www_finding_id = www_finding.id if www_finding else None
        vendor_id = vendor.id

    # --- GET /scans ---
    r_scans = client.get("/scans", params={"status": "completed", "order": "asc"})
    assert r_scans.status_code == 200
    scans_body = r_scans.json()
    assert [s["id"] for s in scans_body] == [s1_id, s2_id]
    assert {"id", "mode", "status", "started_at", "finished_at", "has_observations", "stats"}.issubset(scans_body[0].keys())

    # --- Historical scan validation across all scan-scoped GET endpoints ---
    scan_scoped_paths = [
        "/overview", "/assets", "/infrastructure", "/technologies",
        "/apis", "/changes", "/vulnerabilities", "/third-parties",
        f"/third-parties/{vendor_id}/blast-radius", "/graph",
        f"/evidence/asset/{kyc_id}", "/board-brief",
    ]
    for path in scan_scoped_paths:
        assert client.get(path, params={"scan_id": 0}).status_code == 422, path
        assert client.get(path, params={"scan_id": s1_id, "scan": s2_id}).status_code == 422, path
        assert client.get(path, params={"scan_id": 999999}).status_code == 404, path
        assert client.get(path, params={"scan": s_failed_id}).status_code == 400, path

    # --- GET /overview ---
    ov = client.get("/overview").json()
    assert {"scan_id", "mode", "status", "is_historical", "historical_data_available", "kpis", "cve_funnel", "regulatory_summary", "regulatory_disclaimer", "top_risks", "fix_first", "recent_changes"}.issubset(ov.keys())
    assert ov["scan_id"] == s2_id and ov["is_historical"] is False
    ov_hist = client.get("/overview", params={"scan": s1_id}).json()
    assert ov_hist["scan_id"] == s1_id and ov_hist["is_historical"] is True

    # --- GET /assets ---
    assets = client.get("/assets").json()
    assert isinstance(assets, list) and len(assets) >= 12
    assert {"id", "fqdn", "ip", "env", "in_inventory", "is_shadow", "attribution_score", "attribution_model_version", "criticality", "journeys"}.issubset(assets[0].keys())

    # --- GET /infrastructure ---
    infra = client.get("/infrastructure").json()
    assert isinstance(infra, list) and len(infra) >= 12
    assert {"asset_id", "fqdn", "env", "ip", "asn", "cloud", "cdn_waf", "dns_provider", "ports", "tls", "dns_records"}.issubset(infra[0].keys())

    # --- GET /technologies ---
    techs = client.get("/technologies").json()
    assert isinstance(techs, list) and len(techs) >= 4
    assert {"id", "asset_id", "asset", "product", "vendor", "version", "category", "confidence", "source_url", "fingerprint_method"}.issubset(techs[0].keys())

    # --- GET /apis (sorting, filtering & 422 validation) ---
    apis = client.get("/apis", params={"sort_by": "auth_type", "sort_dir": "asc"}).json()
    assert isinstance(apis, list) and len(apis) >= 4
    assert {"id", "asset", "env", "api_type", "base_url", "auth_type", "documented", "risk_score", "confidence"}.issubset(apis[0].keys())
    assert client.get("/apis", params={"sort_by": "invalid_col"}).status_code == 422
    assert client.get("/apis", params={"sort_dir": "up"}).status_code == 422

    # --- GET /changes ---
    changes = client.get("/changes", params={"scan_id": s2_id}).json()
    assert isinstance(changes, list) and len(changes) >= 1
    assert {"id", "scan_id", "entity_type", "entity_key", "event_type", "diff", "risk_delta", "significance", "observed_at"}.issubset(changes[0].keys())

    # --- GET /vulnerabilities ---
    vulns = client.get("/vulnerabilities").json()
    assert isinstance(vulns, list) and len(vulns) > 0
    assert {"id", "kind", "asset", "technology", "title", "verdict", "severity", "risk_score", "confidence", "osv_id", "compliance_tags", "remediation_action"}.issubset(vulns[0].keys())

    # --- GET /third-parties & /third-parties/{id}/blast-radius ---
    tps = client.get("/third-parties").json()
    assert isinstance(tps, list) and len(tps) > 0
    assert {"id", "name", "category", "sensitivity", "criticality", "risk_score", "historical_snapshot_available", "dependencies"}.issubset(tps[0].keys())

    br = client.get(f"/third-parties/{vendor_id}/blast-radius").json()
    assert {"vendor_id", "affected_assets", "affected_journeys", "total_risk_at_stake", "scan_id"}.issubset(br.keys())
    # Documented ambiguity: unknown vendor returns 200 with empty affected_assets
    br_unknown = client.get("/third-parties/999999/blast-radius")
    assert br_unknown.status_code == 200 and br_unknown.json()["affected_assets"] == []

    # --- GET /graph ---
    gr = client.get("/graph").json()
    assert {"scan_id", "historical_data_available", "third_party_snapshot_available", "graph", "attack_paths"}.issubset(gr.keys())
    assert isinstance(gr["graph"]["nodes"], list) and isinstance(gr["graph"]["edges"], list)

    # --- GET /evidence/{subject_type}/{subject_id} ---
    ev = client.get(f"/evidence/asset/{kyc_id}").json()
    assert isinstance(ev, list) and len(ev) >= 1
    assert {"id", "scan_id", "source", "method", "weight", "raw", "observed_at"}.issubset(ev[0].keys())
    # Documented ambiguity: unknown subject returns 200 with []
    assert client.get("/evidence/asset/999999").status_code == 200
    assert client.get("/evidence/asset/999999").json() == []

    # --- Feedback & Review contracts ---
    assert client.post("/feedback", json={"asset_id": 999999, "label": "confirmed"}).status_code == 404
    assert client.post("/feedback", json={"asset_id": kyc_id, "label": "not_a_label"}).status_code == 422
    if www_finding_id is not None:
        assert client.post("/feedback", json={"asset_id": kyc_id, "label": "confirmed", "finding_id": www_finding_id}).status_code == 422

    r_fb = client.post("/feedback", json={"asset_id": kyc_id, "label": "confirmed", "reason": "CMDB match", "note": "Verified"})
    assert r_fb.status_code == 201
    fb = r_fb.json()
    assert {"id", "feedback_id", "asset_id", "entity_key", "label", "status", "original_prediction", "audit_log_id", "created_at"}.issubset(fb.keys())
    # Duplicate submission rejected with 409
    assert client.post("/feedback", json={"asset_id": kyc_id, "label": "confirmed", "reason": "CMDB match", "note": "Verified"}).status_code == 409

    # PATCH /feedback/{id}/review
    assert client.patch("/feedback/999999/review", json={"status": "approved"}).status_code == 404
    assert client.patch(f"/feedback/{fb['id']}/review", json={"status": "bad_status"}).status_code == 422
    r_rev = client.patch(f"/feedback/{fb['id']}/review", json={"status": "approved", "reviewer": "lead"})
    assert r_rev.status_code == 200 and r_rev.json()["status"] == "approved"
    # Re-approving already approved returns 409
    assert client.patch(f"/feedback/{fb['id']}/review", json={"status": "approved"}).status_code == 409

    # GET /feedback & GET /assets/{id}/feedback
    r_fb_list = client.get("/feedback", params={"status": "approved", "limit": 10, "offset": 0})
    assert r_fb_list.status_code == 200
    assert {"items", "total", "limit", "offset"} == set(r_fb_list.json().keys())
    assert client.get("/feedback", params={"since": "not-a-timestamp"}).status_code == 422
    assert client.get("/feedback", params={"limit": 0}).status_code == 422

    r_asset_fb = client.get(f"/assets/{kyc_id}/feedback")
    assert r_asset_fb.status_code == 200
    assert {"asset", "items", "total"} == set(r_asset_fb.json().keys())
    assert client.get("/assets/999999/feedback").status_code == 404

    # --- Models & Retraining contracts ---
    r_models = client.get("/models/attribution")
    assert r_models.status_code == 200
    assert {"active", "versions", "readiness"} == set(r_models.json().keys())
    # Default min_feedback_samples=2 with only 1 approved feedback -> 400
    assert client.post("/models/attribution/retrain", json={}).status_code == 400
    assert client.post("/models/attribution/retrain", json={"min_f1": 1.5}).status_code == 422

    # --- GET /board-brief, /bench, /audit ---
    bb = client.get("/board-brief").json()
    assert bb["empty"] is False and bb["llm_used"] is False
    assert {"title", "generated_at", "scan", "executive_summary", "risk_summary", "notable_changes", "third_party_risks", "affected_journeys", "top_remediations", "regulatory_summary", "evidence_and_confidence_caveat", "regulatory_disclaimer", "synthetic_data_disclosure"}.issubset(bb.keys())

    bench = client.get("/bench").json()
    assert {"scan_id", "mode", "metrics", "cve_funnel", "reliability_bins", "duration_sec"}.issubset(bench.keys())

    aud = client.get("/audit").json()
    assert aud["audit_chain"]["valid"] is True and len(aud["logs"]) > 0
    assert "<hmac-sha256-verified>" in aud["scope_manifest"]
    assert cfg.scope_secret not in aud["scope_manifest"]
