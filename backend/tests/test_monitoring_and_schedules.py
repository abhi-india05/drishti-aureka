"""Work Package A Tests: Expanded Monitoring Diffs (API, Cert, Dependency, Vendor, Finding), Schedules & Scan Compare."""

from pathlib import Path
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import Asset, ChangeEvent, EntityObservation, Scan
from drishti.core.scope_guard import ScopeGuard, sign_manifest, verify_audit_chain
from drishti.llm.gateway import LlmGateway
from drishti.main import app
from drishti.stages import s08_diff
from drishti.stages.context import ScanContext
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_env(tmp_path: Path, monkeypatch):
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-wp-a-monitoring-secret-32-bytes"
    sign_manifest(test_scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'monitor.db'}",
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


def test_expanded_diff_detects_cert_api_dependency_vendor_and_resolved_finding_changes(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        with SessionLocal() as db:
            guard = ScopeGuard(cfg.scope_file, cfg.scope_secret, db)
            llm = LlmGateway(db, cfg, guard)

            s1 = Scan(mode="fixture", status="completed", stats={"total_risk": 100.0})
            db.add(s1)
            db.flush()
            a1 = Asset(fqdn="www.demobank.test", env="Production", first_seen_scan=s1.id, last_seen_scan=s1.id, status="active")
            db.add(a1)
            db.flush()

            # Scan 1 observations: cert fp_old, REST API with bearer auth, script dep with SRI=True, vendor risk 40, finding 1 active
            db.add(EntityObservation(scan_id=s1.id, entity_type="asset", entity_id=a1.id, snapshot={"fqdn": a1.fqdn, "env": "Production", "ip": "172.28.0.10", "cert_info": {"present": True, "fingerprint": "fp_old", "days_remaining": 90}}))
            db.add(EntityObservation(scan_id=s1.id, entity_type="api", entity_id=10, snapshot={"asset_id": a1.id, "api_type": "REST", "base_url": "http://api.demobank.test/v2", "auth_type": "bearer", "documented": True, "endpoints": ["/v2/a"], "risk_score": 38.0}))
            db.add(EntityObservation(scan_id=s1.id, entity_type="dependency", entity_id=20, snapshot={"asset_id": a1.id, "third_party_id": 30, "kind": "script", "detail": "https://cdn/a.js", "has_sri": True}))
            db.add(EntityObservation(scan_id=s1.id, entity_type="third_party", entity_id=30, snapshot={"name": "VendorCDN", "risk_score": 40.0}))
            db.add(EntityObservation(scan_id=s1.id, entity_type="finding", entity_id=40, snapshot={"asset_id": a1.id, "title": "Old Finding Fixed", "kind": "cve", "verdict": "Applicable", "severity": "High", "risk_score": 60.0}))
            db.commit()

            # Scan 2 observations: cert rotated, API lost auth -> none, dep lost SRI -> False, vendor risk 40 -> 72, finding 40 resolved!
            s2 = Scan(mode="fixture", status="running", stats={"total_risk": 130.0})
            db.add(s2)
            db.flush()
            db.add(EntityObservation(scan_id=s2.id, entity_type="asset", entity_id=a1.id, snapshot={"fqdn": a1.fqdn, "env": "Production", "ip": "172.28.0.10", "cert_info": {"present": True, "fingerprint": "fp_new", "self_signed": True, "days_remaining": 20}}))
            db.add(EntityObservation(scan_id=s2.id, entity_type="api", entity_id=10, snapshot={"asset_id": a1.id, "api_type": "REST", "base_url": "http://api.demobank.test/v2", "auth_type": "none", "documented": True, "endpoints": ["/v2/a", "/v2/b"], "risk_score": 76.0}))
            db.add(EntityObservation(scan_id=s2.id, entity_type="dependency", entity_id=20, snapshot={"asset_id": a1.id, "third_party_id": 30, "kind": "script", "detail": "https://cdn/a.js", "has_sri": False}))
            db.add(EntityObservation(scan_id=s2.id, entity_type="third_party", entity_id=30, snapshot={"name": "VendorCDN", "risk_score": 72.0}))
            db.commit()

            ctx2 = ScanContext(scan_id=s2.id, mode="fixture", db=db, guard=guard, settings=cfg, llm=llm)
            s08_diff.run(ctx2)
            # Re-run must be strictly deduplicated (idempotent)
            count_after_first = db.query(ChangeEvent).filter_by(scan_id=s2.id).count()
            s08_diff.run(ctx2)
            assert db.query(ChangeEvent).filter_by(scan_id=s2.id).count() == count_after_first

            ev_types = {(c.entity_type, c.event_type) for c in db.query(ChangeEvent).filter_by(scan_id=s2.id).all()}
            assert ("certificate", "CHANGED") in ev_types
            assert ("api", "CHANGED") in ev_types
            assert ("dependency", "CHANGED") in ev_types
            assert ("third_party", "CHANGED") in ev_types
            assert ("finding", "RESOLVED") in ev_types
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_schedules_crud_trigger_and_scan_comparison(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        client = TestClient(app)

        # Schedule CRUD
        r_create = client.post("/schedules", json={"name": "Hourly Lab", "mode": "fixture", "interval_minutes": 60, "enabled": True})
        assert r_create.status_code == 201
        sid = r_create.json()["id"]
        assert client.post("/schedules", json={"name": "Hourly Lab", "mode": "fixture", "interval_minutes": 60}).status_code == 409

        r_patch = client.patch(f"/schedules/{sid}", json={"interval_minutes": 15, "enabled": False})
        assert r_patch.status_code == 200 and r_patch.json()["interval_minutes"] == 15 and r_patch.json()["enabled"] is False

        # Trigger schedule synchronously (runs offline fixture scan)
        r_trig = client.post(f"/schedules/{sid}/trigger", params={"wait": "true"})
        assert r_trig.status_code == 200
        scan1_id = r_trig.json()["scan"]["scan_id"]

        # Run second fixture scan with forgotten UAT asset and compare Scan 1 vs Scan 2
        with SessionLocal() as db:
            s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
            scan2_id = s2.id

        r_cmp = client.get("/scans/compare", params={"scan_a": scan1_id, "scan_b": scan2_id})
        assert r_cmp.status_code == 200
        cmp_body = r_cmp.json()
        assert "uat-forgotten.demobank.test" in cmp_body["assets_added"]
        assert cmp_body["risk_delta"] > 0

        # Delete schedule & verify audit chain valid
        assert client.delete(f"/schedules/{sid}").status_code == 200
        assert client.get("/schedules").json() == []
        with SessionLocal() as db:
            assert verify_audit_chain(db)["valid"] is True
    finally:
        app.dependency_overrides.pop(get_db, None)
