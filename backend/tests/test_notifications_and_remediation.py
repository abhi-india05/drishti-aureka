"""Work Packages B & C Tests: Deduplicated Alerts, Delivery Stubs/Retry & Analyst-Fixed vs Scan-Verified Remediation."""

from pathlib import Path
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import Finding, Notification
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.main import app
from drishti.services.notification_service import create_notification_dedup, generate_notifications_for_scan
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_env(tmp_path: Path, monkeypatch):
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-wp-bc-alerts-remed-secret-32b"
    sign_manifest(test_scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'alerts_rem.db'}",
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


def test_notifications_dedup_read_status_preferences_and_honest_external_stub_retry(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        client = TestClient(app)

        # Scan 1 -> Scan 2 (+forgotten UAT) automatically generates notifications from ChangeEvents
        with SessionLocal() as db:
            run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
            s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
            count_before = db.query(Notification).count()
            assert count_before >= 1
            # Re-running notification generation for same scan creates ZERO duplicates
            assert generate_notifications_for_scan(db, s2.id) == 0
            assert db.query(Notification).count() == count_before

        # Verify notifications API & unread count + no secret leakage
        r_list = client.get("/notifications")
        assert r_list.status_code == 200
        body = r_list.json()
        assert body["unread_count"] == body["total"]
        assert cfg.scope_secret not in str(body)

        first_id = body["items"][0]["id"]
        assert client.patch(f"/notifications/{first_id}/read", json={"is_read": True}).json()["is_read"] is True
        assert client.post("/notifications/read-all").status_code == 200
        assert client.get("/notifications").json()["unread_count"] == 0

        # Enable webhook_stub channel -> honest adapter records 'failed' (unconfigured) & retry increments retry_count
        r_pref = client.put(
            "/notifications/preferences/webhook_stub",
            json={"enabled": True, "min_severity": "High", "include_entity_types": []},
        )
        assert r_pref.status_code == 200 and r_pref.json()["external_delivery_implemented"] is False

        with SessionLocal() as db:
            stub_n = create_notification_dedup(
                db,
                dedup_key="test:webhook:1",
                entity_type="asset",
                entity_key="uat-forgotten.demobank.test",
                severity="Critical",
                title="Critical alert",
                summary="Test stub boundary",
                channel="webhook_stub",
                commit=True,
            )
            assert stub_n is not None
            assert stub_n.delivery_status == "failed"
            assert "not configured" in stub_n.last_error.lower()
            stub_id = stub_n.id

        r_retry = client.post(f"/notifications/{stub_id}/retry")
        assert r_retry.status_code == 200
        assert r_retry.json()["retry_count"] == 1
        assert r_retry.json()["delivery_status"] == "retrying"
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_remediation_lifecycle_distinguishes_analyst_fixed_from_system_verified_and_reopens(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        client = TestClient(app)

        # Scan 1 with forgotten UAT (creates exposed_nonprod finding on uat-forgotten.demobank.test)
        with SessionLocal() as db:
            run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
            forg_finding = db.query(Finding).filter(Finding.title.like("%uat-forgotten%")).first()
            pers_finding = db.query(Finding).filter(Finding.cve_id == "CVE-2021-41773").one()
            assert forg_finding is not None
            forg_id, pers_id = forg_finding.id, pers_finding.id

        # 1. Analyst CANNOT directly mark a finding 'verified_fixed' (422)
        bad = client.put(f"/remediations/{forg_id}", json={"status": "verified_fixed"})
        assert bad.status_code == 422

        # 2. Analyst assigns ownership, due date, evidence note, and marks BOTH as 'analyst_marked_fixed'
        r_f = client.put(
            f"/remediations/{forg_id}",
            json={
                "assignee": "alice@demobank.test",
                "owner_team": "Cloud Infra",
                "status": "analyst_marked_fixed",
                "due_date": "2027-01-15T00:00:00Z",
                "evidence_note": "Decommissioned forgotten UAT container per CHG-1042",
            },
        )
        assert r_f.status_code == 200 and r_f.json()["status"] == "analyst_marked_fixed"

        r_p = client.put(
            f"/remediations/{pers_id}",
            json={"assignee": "bob@demobank.test", "status": "analyst_marked_fixed", "evidence_note": "Claimed patched"},
        )
        assert r_p.status_code == 200

        # Summary shows risk in analyst_claimed_fixed_risk, NOT system_verified_risk_removed yet!
        summ1 = client.get("/remediations/summary").json()
        assert summ1["analyst_claimed_fixed_risk"] > 0
        assert summ1["system_verified_risk_removed"] == 0.0

        # 3. Scan 2 WITHOUT forgotten UAT (so forg_finding is genuinely fixed, while pers_finding is STILL present!)
        with SessionLocal() as db:
            s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
            assert s2.stats["remediation_reconciliation"]["verified"] == 1
            assert s2.stats["remediation_reconciliation"]["reopened"] == 1

        # forg_id promoted to system-verified fixed; pers_id automatically reopened!
        forg_after = client.get(f"/remediations/{forg_id}").json()
        pers_after = client.get(f"/remediations/{pers_id}").json()
        assert forg_after["status"] == "verified_fixed"
        assert forg_after["system_verified_scan_id"] == s2.id
        assert pers_after["status"] == "reopened"
        assert pers_after["reopened_count"] == 1

        # Summary now reflects verified risk removed vs reopened risk!
        summ2 = client.get("/remediations/summary").json()
        assert summ2["system_verified_risk_removed"] > 0
        assert summ2["counts_by_status"]["verified_fixed"] == 1
        assert summ2["counts_by_status"]["reopened"] == 1

        # History preserves both analyst and system transitions + audit chain stays valid
        hist = client.get(f"/remediations/{forg_id}/history").json()
        assert [h["to_status"] for h in hist] == ["verified_fixed", "analyst_marked_fixed"]
        assert hist[0]["actor_type"] == "system"
        with SessionLocal() as db:
            assert verify_audit_chain(db)["valid"] is True
    finally:
        app.dependency_overrides.pop(get_db, None)
