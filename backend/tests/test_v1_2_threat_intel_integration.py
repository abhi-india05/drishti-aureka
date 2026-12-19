"""Drishti v1.2 Integration Tests: Offline Demo Scenario, Feed Isolation, Correlation, Review, Alerts & v6->v7 Migration."""

import sqlite3
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.migrations import MIGRATIONS, run_sqlite_migrations
from drishti.core.models import Notification, ThreatIndicator, ThreatMatch
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.main import app
from drishti.services.threat_intel_adapters import FeedTransportError
from drishti.services.threat_intel_ingestion import sync_enabled_feeds
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_env(tmp_path: Path, monkeypatch):
    test_scope = tmp_path / "scope.yaml"
    test_scope.write_text((REPO_ROOT / "scope.lab.example.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-v12-ti-integration-secret-32b"
    sign_manifest(test_scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'ti_int.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
        auth_enabled=False,
        threat_intel_live_enabled=False,
    )
    SessionLocal = get_session_factory(cfg.db_url)
    monkeypatch.setattr(main_module, "get_settings", lambda: cfg)

    def _ov():
        with SessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = _ov
    return SessionLocal, cfg


def test_offline_demo_end_to_end_ingestion_correlation_review_alerts_and_idempotency(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        # 1. Discover assets & findings via deterministic offline fixture scan
        with SessionLocal() as db:
            run_full_scan(db, mode="fixture", settings=cfg)

        client = TestClient(app)

        # 2. Sync enabled offline feeds (offline_fixture + cisa_kev_fixture) & correlate
        r_sync1 = client.post("/threat-intel/feeds/sync", json={"correlate": True})
        assert r_sync1.status_code == 200
        s1 = r_sync1.json()
        assert len(s1["runs"]) == 2
        assert all(r["run"]["status"] == "completed" for r in s1["runs"])
        assert s1["correlation"]["matches_created"] >= 4

        # 3. Repeated sync is strictly idempotent (zero duplicate IOCs, matches, or notifications)
        with SessionLocal() as db:
            ind_count_1 = db.query(ThreatIndicator).count()
            match_count_1 = db.query(ThreatMatch).count()
            notif_count_1 = db.query(Notification).filter_by(entity_type="threat_intel").count()
            assert notif_count_1 >= 1

        r_sync2 = client.post("/threat-intel/feeds/sync", json={"correlate": True})
        assert r_sync2.status_code == 200
        with SessionLocal() as db:
            assert db.query(ThreatIndicator).count() == ind_count_1
            assert db.query(ThreatMatch).count() == match_count_1
            assert db.query(Notification).filter_by(entity_type="threat_intel").count() == notif_count_1

        # 4. Overview accurately reports active vs expired indicators, KEV links, and synthetic disclosure
        ov = client.get("/threat-intel/overview").json()
        assert ov["total_active_indicators"] == 7
        assert ov["expired_indicators"] == 1
        assert ov["total_kev_entries"] == 4
        assert ov["matches_summary"]["kev_linked_findings"] >= 1
        assert ov["contains_synthetic_fixtures"] is True

        # 5. Matches cover IP, domain, URL, vendor, technology, and KEV correlations
        matches = client.get("/threat-intel/matches").json()["items"]
        cats = {m["match_category"] for m in matches}
        assert {"exact_ip_match", "normalized_domain_match", "exact_url_match", "vendor_associated_context", "cve_kev_match"}.issubset(cats)

        # 6. Vulnerabilities endpoint enriched with KEV context & threat_match_count
        vulns = client.get("/vulnerabilities").json()
        kev_vulns = [v for v in vulns if v.get("kev_context") is not None]
        assert len(kev_vulns) >= 1
        assert kev_vulns[0]["kev_context"]["cve_id"] == "CVE-2021-41773"
        assert kev_vulns[0]["threat_match_count"] >= 1

        # 7. Analyst reviews a match (confirm -> then reject), audit trail recorded, underlying IOC preserved!
        target_match = next(m for m in matches if m["indicator"] is not None)
        ind_id = target_match["indicator"]["id"]

        r_conf = client.patch(
            f"/threat-intel/matches/{target_match['id']}/review",
            json={"disposition": "confirmed", "reason": "Confirmed via lab log correlation", "notes": "Ticket SEC-9"},
        )
        assert r_conf.status_code == 200 and r_conf.json()["disposition"] == "confirmed"

        # Re-correlating MUST NOT overwrite analyst disposition!
        client.post("/threat-intel/correlate")
        after_recorr = [m for m in client.get("/threat-intel/matches").json()["items"] if m["id"] == target_match["id"]][0]
        assert after_recorr["disposition"] == "confirmed"

        # Rejecting preserves underlying indicator and appends review history
        r_rej = client.patch(
            f"/threat-intel/matches/{target_match['id']}/review",
            json={"disposition": "rejected", "reason": "False positive in isolated lab"},
        )
        assert r_rej.status_code == 200
        assert len(r_rej.json()["review_history"]) == 2
        with SessionLocal() as db:
            assert db.get(ThreatIndicator, ind_id) is not None
            assert verify_audit_chain(db)["valid"] is True
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_feed_failure_isolation_does_not_block_other_sources_or_scans(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        with SessionLocal() as db:
            with patch(
                "drishti.services.threat_intel_adapters.OfflineFixtureIocAdapter.fetch",
                side_effect=FeedTransportError("Simulated upstream failure"),
            ):
                results = sync_enabled_feeds(db, settings=cfg, trigger_mode="manual", actor="tester")
            by_key = {r["source"]["source_key"]: r for r in results}
            assert by_key["offline_fixture"]["run"]["status"] == "failed"
            assert by_key["offline_fixture"]["source"]["status"] == "error"
            # Second source still succeeded completely!
            assert by_key["cisa_kev_fixture"]["run"]["status"] == "completed"
            assert by_key["cisa_kev_fixture"]["source"]["status"] == "healthy"
            # Normal scan still succeeds cleanly even if a TI feed is in error state
            scan = run_full_scan(db, mode="fixture", settings=cfg)
            assert scan.status == "completed"
            assert verify_audit_chain(db)["valid"] is True
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_migration_v6_to_v7_preserves_existing_data_and_is_idempotent(tmp_path: Path):
    db_file = tmp_path / "v6_to_v7.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, mode TEXT, status TEXT, started_at DATETIME, finished_at DATETIME, stats JSON)")
        conn.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY, ts DATETIME, action TEXT, target TEXT, technique TEXT, allowed BOOLEAN, reason TEXT, prev_hash TEXT, row_hash TEXT)")
        conn.execute("CREATE TABLE assets (id INTEGER PRIMARY KEY, fqdn TEXT)")
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE change_events (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE entity_observations (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE technologies (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE third_parties (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO scans (id, mode, status, stats) VALUES (1, 'lab', 'completed', '{}')")
        conn.commit()

        assert run_sqlite_migrations(conn, db_path=db_file, migrations=MIGRATIONS[:6], create_backup=False)["current_version"] == 6
        r7 = run_sqlite_migrations(conn, db_path=db_file, migrations=MIGRATIONS[:7], create_backup=True)
        assert r7["applied"] == ["0007_v1_2_threat_intelligence_foundation"] and r7["current_version"] == 7
        assert r7["backup_file"] and Path(r7["backup_file"]).exists()
        # Idempotent repeat
        assert run_sqlite_migrations(conn, db_path=db_file, migrations=MIGRATIONS[:7], create_backup=True)["applied"] == []
        # Preserved scan row
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1
        tbls = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {
            "threat_feed_sources",
            "threat_feed_runs",
            "threat_indicators",
            "kev_entries",
            "threat_matches",
            "threat_match_reviews",
        }.issubset(tbls)
