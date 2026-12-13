from pathlib import Path
from fastapi.testclient import TestClient

from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import (
    Asset, ChangeEvent, Dependency, EntityObservation, Evidence, Finding, Scan, Technology, ThirdParty,
)
from drishti.core.scope_guard import sign_manifest
from drishti.main import app
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_cfg(tmp_path: Path) -> Settings:
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-day4-timetravel-secret-32-bytes"
    sign_manifest(test_scope, secret)
    return Settings(
        db_url=f"sqlite:///{tmp_path / 'timetravel.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
    )


def test_historical_time_travel_isolation_validation_and_zero_state_mixing(tmp_path: Path):
    cfg = _make_cfg(tmp_path)
    SessionLocal = get_session_factory(cfg.db_url)

    def _override_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with SessionLocal() as db:
            # Scan 1: Baseline (11 assets, Apache 2.4.49, no uat-forgotten)
            s1 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
            assert s1.status == "completed"
            s1_id = s1.id

            # Verify ThirdParty observations were persisted for Scan 1
            s1_tp_obs = db.query(EntityObservation).filter_by(scan_id=s1_id, entity_type="third_party").all()
            assert len(s1_tp_obs) > 0

            # Scan 2: Add forgotten UAT asset + mutate live Technology version & ThirdParty vendor AFTER Scan 1
            s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
            assert s2.status == "completed"
            s2_id = s2.id

            # Mutate live Technology version to 2.4.58 and add a brand-new Scan 2 vendor + evidence row
            ap_tech = db.query(Technology).filter_by(product="http_server").first()
            assert ap_tech is not None
            ap_tech.version = "2.4.58"
            ap_tech.upstream_version = "2.4.58"
            new_tp = ThirdParty(name="FutureVendorOnlyInScan2", domain_pattern="future.example.test", category="Analytics", sensitivity=3, criticality=3, risk_score=88.0)
            db.add(new_tp)
            db.flush()
            leg_asset = db.query(Asset).filter_by(fqdn="legacy.demobank.test").one()
            db.add(Evidence(
                scan_id=s2_id, subject_type="asset", subject_id=leg_asset.id,
                source="future_probe", method="scan2_only", raw={"note": "scan2 only"}, weight=0.9,
            ))

            # Add a failed scan & a completed scan with NO observations to verify validation & unavailable handling
            s_failed = Scan(mode="lab", status="failed", stats={"error": "simulated"})
            s_empty_obs = Scan(mode="lab", status="completed", stats={})
            db.add_all([s_failed, s_empty_obs])
            db.commit()
            s_failed_id = s_failed.id
            s_empty_id = s_empty_obs.id
            leg_id = leg_asset.id
            s1_obs_count_before = db.query(EntityObservation).filter_by(scan_id=s1_id).count()

        client = TestClient(app)

        # 1. Invalid / future / non-completed scan IDs rejected cleanly across endpoints
        assert client.get("/overview", params={"scan_id": 99999}).status_code == 404
        assert client.get("/assets", params={"scan": 99999}).status_code == 404
        assert client.get("/graph", params={"scan_id": s_failed_id}).status_code == 400
        assert client.get("/vulnerabilities", params={"scan": s_failed_id}).status_code == 400
        assert client.get("/assets", params={"scan_id": 0}).status_code == 422
        assert client.get("/assets", params={"scan_id": s1_id, "scan": s2_id}).status_code == 422

        # 2. Historical Scan 1 returns strictly Scan 1 state (supports both ?scan_id=K and ?scan=K)
        ov1 = client.get("/overview", params={"scan": s1_id}).json()
        assert ov1["scan_id"] == s1_id
        assert ov1["is_historical"] is True
        assert ov1["historical_data_available"] is True

        assets1 = client.get("/assets", params={"scan_id": s1_id}).json()
        assets2 = client.get("/assets", params={"scan_id": s2_id}).json()
        fqdns1 = {a["fqdn"] for a in assets1}
        fqdns2 = {a["fqdn"] for a in assets2}
        assert "uat-forgotten.demobank.test" not in fqdns1
        assert "uat-forgotten.demobank.test" in fqdns2

        # 3. Historical /vulnerabilities does NOT leak mutated live Technology version (still 2.4.49 in Scan 1!)
        vulns1 = client.get("/vulnerabilities", params={"scan_id": s1_id}).json()
        ap_vulns1 = [v for v in vulns1 if v["cve_id"] == "CVE-2021-41773"]
        assert len(ap_vulns1) == 1
        assert "2.4.49" in ap_vulns1[0]["technology"]
        assert "2.4.58" not in ap_vulns1[0]["technology"]

        # 4. Historical /third-parties and /graph do NOT leak FutureVendorOnlyInScan2 or uat-forgotten
        tps1 = client.get("/third-parties", params={"scan_id": s1_id}).json()
        assert all(t["name"] != "FutureVendorOnlyInScan2" for t in tps1)
        assert all(t["historical_snapshot_available"] is True for t in tps1)

        graph1 = client.get("/graph", params={"scan": s1_id}).json()
        graph2 = client.get("/graph", params={"scan": s2_id}).json()
        g1_labels = {n["data"]["label"] for n in graph1["graph"]["nodes"]}
        g2_labels = {n["data"]["label"] for n in graph2["graph"]["nodes"]}
        assert "uat-forgotten.demobank.test" not in g1_labels
        assert "FutureVendorOnlyInScan2" not in g1_labels
        assert "uat-forgotten.demobank.test" in g2_labels

        # 5. Historical /infrastructure and /technologies match Scan 1
        infra1 = client.get("/infrastructure", params={"scan_id": s1_id}).json()
        assert all(row["fqdn"] != "uat-forgotten.demobank.test" for row in infra1)
        techs1 = client.get("/technologies", params={"scan_id": s1_id}).json()
        ap_t1 = [t for t in techs1 if t["product"] == "http_server"]
        assert len(ap_t1) == 1 and ap_t1[0]["version"] == "2.4.49"

        # 6. Historical /evidence does NOT leak Scan 2 evidence into Scan 1
        ev1 = client.get(f"/evidence/asset/{leg_id}", params={"scan_id": s1_id}).json()
        ev2 = client.get(f"/evidence/asset/{leg_id}", params={"scan_id": s2_id}).json()
        assert all(e["source"] != "future_probe" for e in ev1)
        assert any(e["source"] == "future_probe" for e in ev2)

        # 7. Completed scan with NO observations returns empty & historical_data_available=False (never current data!)
        ov_empty = client.get("/overview", params={"scan_id": s_empty_id}).json()
        assert ov_empty["historical_data_available"] is False
        assert ov_empty["kpis"]["assets"] == 0
        assert client.get("/assets", params={"scan_id": s_empty_id}).json() == []
        assert client.get("/third-parties", params={"scan_id": s_empty_id}).json() == []

        # 8. Historical queries never mutate stored observations
        with SessionLocal() as db:
            assert db.query(EntityObservation).filter_by(scan_id=s1_id).count() == s1_obs_count_before
    finally:
        app.dependency_overrides.pop(get_db, None)
