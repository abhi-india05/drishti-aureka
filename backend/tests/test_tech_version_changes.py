from pathlib import Path
from fastapi.testclient import TestClient

from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import (
    Asset, ChangeEvent, EntityObservation, Evidence, Finding, Scan, Technology,
)
from drishti.core.scope_guard import ScopeGuard, sign_manifest
from drishti.engines.tech_cve import classify_version_change
from drishti.llm.gateway import LlmGateway
from drishti.main import app
from drishti.stages import s08_diff
from drishti.stages.context import ScanContext

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_semantic_and_distro_version_change_classifier():
    assert classify_version_change("2.4.49", "2.4.58")["direction"] == "upgrade"
    assert classify_version_change("2.4.58", "2.4.49")["direction"] == "downgrade"
    assert classify_version_change("1.27", "1.27.0")["changed"] is False
    assert classify_version_change("8.9p1", "8.9p1", "3ubuntu0.6", "3ubuntu0.10")["direction"] == "distro_patch_upgrade"
    assert classify_version_change("8.9p1", "8.9p1", "3ubuntu0.10", "3ubuntu0.6")["direction"] == "distro_patch_downgrade"
    assert classify_version_change("8.9p1", "8.9p1", "3ubuntu0.10", "3ubuntu0.10")["changed"] is False
    assert classify_version_change(None, "2.4.58")["changed"] is False
    assert classify_version_change("unknown", "2.4.58")["changed"] is False
    # Malformed non-semver strings handled safely without raising
    mal = classify_version_change("build-alpha", "build-beta")
    assert mal["changed"] is True and mal["direction"] == "changed"
    assert classify_version_change("build-alpha", "build-alpha")["changed"] is False


def test_multiscan_tech_version_changes_cve_delta_idempotency_and_immutability(tmp_path: Path):
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-day3-tech-change-secret-32-bytes"
    sign_manifest(test_scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'tech_diff.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
    )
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
            guard = ScopeGuard(cfg.scope_file, cfg.scope_secret, db)
            llm = LlmGateway(db, cfg, guard)

            # Seed Scan 1 (completed baseline)
            s1 = Scan(mode="fixture", status="completed", stats={"total_risk": 150.0})
            db.add(s1)
            db.flush()

            a_leg = Asset(fqdn="legacy.demobank.test", env="Production", first_seen_scan=s1.id, last_seen_scan=s1.id, status="active")
            a_ssh = Asset(fqdn="ssh.demobank.test", env="Production", first_seen_scan=s1.id, last_seen_scan=s1.id, status="active")
            a_www = Asset(fqdn="www.demobank.test", env="Production", first_seen_scan=s1.id, last_seen_scan=s1.id, status="active")
            db.add_all([a_leg, a_ssh, a_www])
            db.flush()

            t_ap = Technology(asset_id=a_leg.id, product="http_server", vendor="apache", version="2.4.49", upstream_version="2.4.49", category="web_server", confidence=0.92, first_seen_scan=s1.id, last_seen_scan=s1.id, status="active")
            t_ssh = Technology(asset_id=a_ssh.id, product="openssh", vendor="openbsd", version="8.9p1 Ubuntu-3ubuntu0.6", upstream_version="8.9p1", distro="ubuntu", distro_pkg_rev="3ubuntu0.6", category="ssh_server", confidence=0.95, first_seen_scan=s1.id, last_seen_scan=s1.id, status="active")
            t_ng = Technology(asset_id=a_www.id, product="nginx", vendor="f5", version="1.27", upstream_version="1.27", category="web_server", confidence=0.92, first_seen_scan=s1.id, last_seen_scan=s1.id, status="active")
            t_low = Technology(asset_id=a_www.id, product="custom_lib", vendor="unknown", version="1.0", upstream_version="1.0", category="js_library", confidence=0.35, first_seen_scan=s1.id, last_seen_scan=s1.id, status="active")
            db.add_all([t_ap, t_ssh, t_ng, t_low])
            db.flush()

            # Scan 1 observations: Apache 2.4.49 (with CVE-2021-41773), OpenSSH 3ubuntu0.6, Nginx 1.27, low-conf lib 1.0
            for a in (a_leg, a_ssh, a_www):
                db.add(EntityObservation(scan_id=s1.id, entity_type="asset", entity_id=a.id, snapshot={"fqdn": a.fqdn, "env": a.env, "status": "active"}))
            for t in (t_ap, t_ssh, t_ng, t_low):
                db.add(EntityObservation(
                    scan_id=s1.id, entity_type="technology", entity_id=t.id,
                    snapshot={
                        "asset_id": t.asset_id, "product": t.product, "version": t.version,
                        "upstream_version": t.upstream_version, "distro": t.distro,
                        "distro_pkg_rev": t.distro_pkg_rev, "confidence": t.confidence, "status": "active",
                    },
                ))
            db.add(EntityObservation(
                scan_id=s1.id, entity_type="finding", entity_id=101,
                snapshot={"asset_id": a_leg.id, "tech_id": t_ap.id, "cve_id": "CVE-2021-41773", "verdict": "Applicable", "risk_score": 85.0},
            ))
            db.commit()

            # Scan 2: Identical versions (nginx 1.27 -> 1.27.0 normalized equal; low-conf lib 1.0 -> 2.0 ignored!) -> ZERO tech change events
            s2 = Scan(mode="fixture", status="running", stats={"total_risk": 150.0})
            db.add(s2)
            db.flush()
            for a in (a_leg, a_ssh, a_www):
                db.add(EntityObservation(scan_id=s2.id, entity_type="asset", entity_id=a.id, snapshot={"fqdn": a.fqdn, "env": a.env, "status": "active"}))
            db.add(EntityObservation(scan_id=s2.id, entity_type="technology", entity_id=t_ap.id, snapshot={"asset_id": a_leg.id, "product": "http_server", "version": "2.4.49", "upstream_version": "2.4.49", "confidence": 0.92, "status": "active"}))
            db.add(EntityObservation(scan_id=s2.id, entity_type="technology", entity_id=t_ssh.id, snapshot={"asset_id": a_ssh.id, "product": "openssh", "version": "8.9p1 Ubuntu-3ubuntu0.6", "upstream_version": "8.9p1", "distro": "ubuntu", "distro_pkg_rev": "3ubuntu0.6", "confidence": 0.95, "status": "active"}))
            db.add(EntityObservation(scan_id=s2.id, entity_type="technology", entity_id=t_ng.id, snapshot={"asset_id": a_www.id, "product": "nginx", "version": "1.27.0", "upstream_version": "1.27.0", "confidence": 0.92, "status": "active"}))
            db.add(EntityObservation(scan_id=s2.id, entity_type="technology", entity_id=t_low.id, snapshot={"asset_id": a_www.id, "product": "custom_lib", "version": "2.0", "upstream_version": "2.0", "confidence": 0.35, "status": "active"}))
            db.add(EntityObservation(scan_id=s2.id, entity_type="finding", entity_id=101, snapshot={"asset_id": a_leg.id, "tech_id": t_ap.id, "cve_id": "CVE-2021-41773", "verdict": "Applicable", "risk_score": 85.0}))
            db.commit()

            ctx2 = ScanContext(scan_id=s2.id, mode="fixture", db=db, guard=guard, settings=cfg, llm=llm)
            s08_diff.run(ctx2)
            s2.status = "completed"
            db.commit()
            assert db.query(ChangeEvent).filter_by(scan_id=s2.id, entity_type="technology").count() == 0

            # Scan 3: Apache upgrades 2.4.49 -> 2.4.58 (removes CVE-2021-41773), OpenSSH patches 3ubuntu0.6 -> 3ubuntu0.10, Nginx downgrades 1.27.0 -> 1.25.0 (adds CVE-2024-7347)
            s3 = Scan(mode="fixture", status="running", stats={"total_risk": 90.0})
            db.add(s3)
            db.flush()
            for a in (a_leg, a_ssh, a_www):
                db.add(EntityObservation(scan_id=s3.id, entity_type="asset", entity_id=a.id, snapshot={"fqdn": a.fqdn, "env": a.env, "status": "active"}))
            db.add(EntityObservation(scan_id=s3.id, entity_type="technology", entity_id=t_ap.id, snapshot={"asset_id": a_leg.id, "product": "http_server", "version": "2.4.58", "upstream_version": "2.4.58", "confidence": 0.92, "status": "active"}))
            db.add(EntityObservation(scan_id=s3.id, entity_type="technology", entity_id=t_ssh.id, snapshot={"asset_id": a_ssh.id, "product": "openssh", "version": "8.9p1 Ubuntu-3ubuntu0.10", "upstream_version": "8.9p1", "distro": "ubuntu", "distro_pkg_rev": "3ubuntu0.10", "confidence": 0.95, "status": "active"}))
            db.add(EntityObservation(scan_id=s3.id, entity_type="technology", entity_id=t_ng.id, snapshot={"asset_id": a_www.id, "product": "nginx", "version": "1.25.0", "upstream_version": "1.25.0", "confidence": 0.92, "status": "active"}))
            db.add(EntityObservation(scan_id=s3.id, entity_type="finding", entity_id=202, snapshot={"asset_id": a_www.id, "tech_id": t_ng.id, "cve_id": "CVE-2024-7347", "verdict": "Applicable", "risk_score": 45.0}))
            db.commit()

            ctx3 = ScanContext(scan_id=s3.id, mode="fixture", db=db, guard=guard, settings=cfg, llm=llm)
            s08_diff.run(ctx3)
            # Re-running diff must be strictly idempotent (zero duplicate ChangeEvents or Evidence rows)
            s08_diff.run(ctx3)
            s3.status = "completed"
            db.commit()

            tech_events = db.query(ChangeEvent).filter_by(scan_id=s3.id, entity_type="technology").all()
            assert len(tech_events) == 3
            by_key = {e.entity_key: e for e in tech_events}

            ap_ev = by_key["legacy.demobank.test:http_server"]
            assert ap_ev.diff["old_version"] == "2.4.49"
            assert ap_ev.diff["new_version"] == "2.4.58"
            assert ap_ev.diff["direction"] == "upgrade"
            assert ap_ev.diff["cves_removed"] == ["CVE-2021-41773"]
            assert ap_ev.diff["cves_added"] == []
            assert ap_ev.risk_delta == -85.0

            ssh_ev = by_key["ssh.demobank.test:openssh"]
            assert ssh_ev.diff["direction"] == "distro_patch_upgrade"
            assert ssh_ev.diff["old_distro_pkg_rev"] == "3ubuntu0.6"
            assert ssh_ev.diff["new_distro_pkg_rev"] == "3ubuntu0.10"

            ng_ev = by_key["www.demobank.test:nginx"]
            assert ng_ev.diff["direction"] == "downgrade"
            assert ng_ev.diff["cves_added"] == ["CVE-2024-7347"]
            assert ng_ev.significance == "Critical"

            # Evidence row recorded for each changed technology (exact 1 per tech)
            assert db.query(Evidence).filter_by(scan_id=s3.id, source="diff_engine", method="version_change").count() == 3

            # Historical Scan 1 observation remains completely immutable (still 2.4.49)
            s1_ap_obs = db.query(EntityObservation).filter_by(scan_id=s1.id, entity_type="technology", entity_id=t_ap.id).one()
            assert s1_ap_obs.snapshot["version"] == "2.4.49"
            s3_id = s3.id

        # Verify GET /changes endpoint
        client = TestClient(app)
        resp = client.get("/changes", params={"scan_id": s3_id, "entity_type": "technology"})
        assert resp.status_code == 200
        items = resp.json()
        assert len(items) == 3
        assert all(item["observed_at"] for item in items)
        assert client.get("/changes", params={"scan_id": 99999}).status_code == 404
    finally:
        app.dependency_overrides.pop(get_db, None)
