"""Drishti Master End-to-End Integration Tests: SBOM, Exact URL+Hash TI Correlation, SIEM Test Receiver, Asset History, Ops Health, NL Queries & v7->v8 Migration."""

import sqlite3
from pathlib import Path
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.migrations import MIGRATIONS, run_sqlite_migrations
from drishti.core.models import Asset
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.engines.sbom_engine import parse_sbom_payload
from drishti.main import app
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_env(tmp_path: Path, monkeypatch):
    test_scope = tmp_path / "scope.yaml"
    test_scope.write_text((REPO_ROOT / "scope.lab.example.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-master-e2e-secret-32-bytes-key"
    sign_manifest(test_scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'master_e2e.db'}", scope_file=test_scope, scope_secret=secret,
        lab_dir=REPO_ROOT / "lab", cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none", auth_enabled=False, threat_intel_live_enabled=False,
    )
    SessionLocal = get_session_factory(cfg.db_url)
    monkeypatch.setattr(main_module, "get_settings", lambda: cfg)

    def _ov():
        with SessionLocal() as db: yield db
    app.dependency_overrides[get_db] = _ov
    return SessionLocal, cfg


def test_complete_offline_hackathon_demo_acts_1_through_8(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        client = TestClient(app)

        with SessionLocal() as db:
            run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
            run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
            run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
            legacy_id = db.query(Asset).filter_by(fqdn="legacy.demobank.test").one().id

        r_hist = client.get(f"/assets/{legacy_id}/history")
        assert r_hist.status_code == 200 and r_hist.json()["asset"]["ownership_classification"]["category"] == "confirmed_org" and len(r_hist.json()["timeline"]) == 3

        assert client.post("/sbom/ingest-demo").status_code == 201
        sbom_ov = client.get("/sbom").json()
        assert sbom_ov["summary"]["total_components"] == 4 and sbom_ov["summary"]["transitive_components"] == 1
        assert sbom_ov["summary"]["typosquat_suspects"] == 1 and sbom_ov["summary"]["vulnerable_components"] >= 2

        lodash_comp = next(c for c in sbom_ov["components"] if c["name"] == "lodash")
        r_br = client.get(f"/sbom/blast-radius/{lodash_comp['id']}")
        assert r_br.status_code == 200 and r_br.json()["dependency_chain"]["depth"] == "transitive"
        assert r_br.json()["affected_asset"]["fqdn"] == "netbanking.demobank.test"
        assert r_br.json()["associated_vendor"]["name"] == "VendorAnalyticsCDN"

        assert client.post("/threat-intel/feeds/sync", json={"correlate": True}).status_code == 200
        cats = {m["match_category"] for m in client.get("/threat-intel/matches").json()["items"]}
        assert {"exact_ip_match", "normalized_domain_match", "exact_url_match", "exact_hash_match", "vendor_associated_context", "technology_associated_context", "cve_kev_match"}.issubset(cats)

        node_types = {n["data"]["type"] for n in client.get("/graph").json()["graph"]["nodes"]}
        assert "ThreatIntel" in node_types and "SbomComponent" in node_types

        r_nl_sbom = client.post("/query", json={"question": "Identify dependencies associated with known vulnerabilities"})
        assert r_nl_sbom.status_code == 200 and r_nl_sbom.json()["parsed_query"]["entity"] == "sbom_component" and len(r_nl_sbom.json()["items"]) >= 2

        r_nl_ti = client.post("/query", json={"question": "Find threat indicators matching a vendor"})
        assert r_nl_ti.status_code == 200 and r_nl_ti.json()["parsed_query"]["entity"] == "threat_match" and len(r_nl_ti.json()["items"]) >= 1

        assert client.post("/integrations/siem_local_test/test", json={"dedup_key": "demo:siem:1"}).json()["delivery"]["delivery_status"] == "delivered_test_receiver"
        assert client.post("/integrations/siem_local_test/test", json={"dedup_key": "demo:siem:1"}).json()["deduplicated"] is True
        assert client.post("/integrations/itsm_jira_stub/test", json={"dedup_key": "demo:itsm:1"}).json()["delivery"]["delivery_status"] == "failed_unconfigured"

        oh = client.get("/operations/health").json()
        assert oh["database"]["schema_version"] == 8 and oh["audit_chain"]["valid"] is True
        bb = client.get("/board-brief").json()
        assert bb["threat_intelligence_summary"]["active_matches"] >= 6 and bb["supply_chain_sbom_summary"]["total_components"] == 4

        with SessionLocal() as db:
            assert verify_audit_chain(db)["valid"] is True
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_spdx_sbom_parser_and_v7_to_v8_migration_safety(tmp_path: Path):
    spdx_doc = {
        "spdxVersion": "SPDX-2.3", "name": "mobile-api-spdx",
        "packages": [
            {"SPDXID": "SPDXRef-Pkg1", "name": "jquery", "versionInfo": "3.4.1", "licenseDeclared": "MIT", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/jquery@3.4.1"}]},
            {"SPDXID": "SPDXRef-Pkg2", "name": "gpl-helper", "versionInfo": "1.0.0", "licenseDeclared": "GPL-3.0-only"},
        ],
    }
    parsed = parse_sbom_payload(spdx_doc, cache_dir=REPO_ROOT / "data" / "cache")
    assert parsed["sbom_format"] == "spdx" and parsed["transitive_graph_available"] is False and len(parsed["components"][0]["vuln_ids"]) >= 1
    assert parsed["components"][1]["license_policy_risk"] == "copyleft_review"

    db_file = tmp_path / "v7_to_v8.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        for tsql in (
            "CREATE TABLE scans (id INTEGER PRIMARY KEY, mode TEXT, status TEXT, started_at DATETIME, finished_at DATETIME, stats JSON)",
            "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, ts DATETIME, action TEXT, target TEXT, technique TEXT, allowed BOOLEAN, reason TEXT, prev_hash TEXT, row_hash TEXT)",
            "CREATE TABLE assets (id INTEGER PRIMARY KEY, fqdn TEXT)",
            "CREATE TABLE findings (id INTEGER PRIMARY KEY)",
            "CREATE TABLE change_events (id INTEGER PRIMARY KEY)",
            "CREATE TABLE entity_observations (id INTEGER PRIMARY KEY)",
            "CREATE TABLE technologies (id INTEGER PRIMARY KEY)",
            "CREATE TABLE third_parties (id INTEGER PRIMARY KEY)",
        ):
            conn.execute(tsql)
        conn.execute("INSERT INTO scans (id, mode, status, stats) VALUES (1, 'lab', 'completed', '{}')")
        conn.commit()
        assert run_sqlite_migrations(conn, db_path=db_file, migrations=MIGRATIONS[:7], create_backup=False)["current_version"] == 7
        r8 = run_sqlite_migrations(conn, db_path=db_file, migrations=MIGRATIONS, create_backup=True)
        assert r8["applied"] == ["0008_v1_3_sbom_and_integrations"] and r8["current_version"] == 8 and r8["backup_file"]
        assert run_sqlite_migrations(conn, db_path=db_file, migrations=MIGRATIONS, create_backup=True)["applied"] == []
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1
