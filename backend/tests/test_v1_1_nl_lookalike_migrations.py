"""Drishti v1.1 WP8, WP9 & WP10 Tests: NL Query Edge Cases, IDN Lookalike Evidence & v5->v6 Migration Safety."""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.migrations import MIGRATIONS, run_sqlite_migrations
from drishti.core.scope_guard import sign_manifest
from drishti.engines.lookalike import detect_lookalike_domains, normalize_domain_idn
from drishti.engines.nl_query import QueryValidationError, parse_nl_to_structured_query
from drishti.main import app
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_nl_query_rejects_unsupported_ambiguous_and_contradictory_questions():
    for off_topic in ("What is the weather in Bengaluru today?", "Tell me a joke about penguins", "Summarize quarterly revenue growth"):
        with pytest.raises(QueryValidationError) as exc_info:
            parse_nl_to_structured_query(off_topic)
        assert exc_info.value.error_code == "unsupported_question" and len(exc_info.value.suggestions) >= 1

    with pytest.raises(QueryValidationError) as exc_amb:
        parse_nl_to_structured_query("Show assets and vendors")
    assert exc_amb.value.error_code == "ambiguous_question"

    with pytest.raises(QueryValidationError) as exc_cmp:
        parse_nl_to_structured_query("Compare scans")
    assert exc_cmp.value.error_code == "ambiguous_comparison"

    with pytest.raises(QueryValidationError) as exc_c1:
        parse_nl_to_structured_query("Show documented undocumented APIs")
    assert exc_c1.value.error_code == "contradictory_filters"

    with pytest.raises(QueryValidationError) as exc_c2:
        parse_nl_to_structured_query("Show findings with risk > 80 and risk < 40")
    assert exc_c2.value.error_code == "contradictory_filters"


def test_nl_query_historical_and_comparison_api_execution(tmp_path: Path, monkeypatch):
    test_scope = tmp_path / "scope.yaml"
    test_scope.write_text((REPO_ROOT / "scope.lab.example.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-v11-nl-compare-secret-32-bytes"
    sign_manifest(test_scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'nl_v11.db'}", scope_file=test_scope, scope_secret=secret,
        lab_dir=REPO_ROOT / "lab", cache_dir=REPO_ROOT / "data" / "cache", auth_enabled=False,
    )
    SessionLocal = get_session_factory(cfg.db_url)
    monkeypatch.setattr(main_module, "get_settings", lambda: cfg)

    def _ov():
        with SessionLocal() as db: yield db
    app.dependency_overrides[get_db] = _ov
    try:
        with SessionLocal() as db:
            s1 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
            s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
            s1_id, s2_id = s1.id, s2.id

        client = TestClient(app)
        r_unsup = client.post("/query", json={"question": "What is the stock price today?"})
        assert r_unsup.status_code == 422 and r_unsup.json()["detail"]["error_code"] == "unsupported_question"

        r_hist = client.post("/query", json={"question": f"Show UAT assets in scan {s1_id}"})
        assert r_hist.status_code == 200 and r_hist.json()["scan_id"] == s1_id
        assert all(i["fqdn"] != "uat-forgotten.demobank.test" for i in r_hist.json()["items"])

        r_cmp = client.post("/query", json={"question": f"Compare scan {s1_id} and scan {s2_id}"})
        assert r_cmp.status_code == 200 and r_cmp.json()["query_mode"] == "compare"
        assert "uat-forgotten.demobank.test" in r_cmp.json()["comparison"]["assets_added"]
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_lookalike_idn_normalization_and_heuristic_provenance():
    assert normalize_domain_idn("demobank.test")["ascii"] == "demobank.test"
    assert normalize_domain_idn("bad\r\nhost.test") is None
    assert normalize_domain_idn("http://evil.test/path") is None

    idn_norm = normalize_domain_idn("demob\u0430nk.test")
    assert idn_norm is not None and idn_norm["is_idn"] is True and idn_norm["has_punycode"] is True

    matches = detect_lookalike_domains(
        ["demobank.test"], ["demobank.test"],
        [
            {"fqdn": "demob\u0430nk.test", "ct_observed": True, "dns_resolved_ip": "198.51.100.99", "brand_token_hit": True},
            {"fqdn": "www.demobank.test", "ct_observed": True, "dns_resolved_ip": "172.28.0.10", "brand_token_hit": True},
        ],
    )
    assert len(matches) == 1
    m = matches[0]
    assert m["permutation_type"] == "idn_homograph"
    assert m["detection_mode"] == "offline_fixture"
    assert m["score_type"] == "uncalibrated_heuristic"
    assert m["evidence"]["heuristic_breakdown"]["score_type"] == "uncalibrated_heuristic"


def test_migration_v5_to_v6_deduplicates_notifications_and_creates_leases(tmp_path: Path):
    db_file = tmp_path / "v5_upgrade.db"
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, mode TEXT, status TEXT, started_at DATETIME, finished_at DATETIME, stats JSON)")
        conn.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY, ts DATETIME, action TEXT, target TEXT, technique TEXT, allowed BOOLEAN, reason TEXT, prev_hash TEXT, row_hash TEXT)")
        conn.execute("CREATE TABLE assets (id INTEGER PRIMARY KEY, fqdn TEXT)")
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE change_events (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE entity_observations (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE technologies (id INTEGER PRIMARY KEY)")
        conn.commit()

        assert run_sqlite_migrations(conn, db_path=db_file, migrations=MIGRATIONS[:5], create_backup=False)["current_version"] == 5
        now_s = datetime.now(timezone.utc).isoformat()
        for _ in range(2):
            conn.execute(
                "INSERT INTO notifications (dedup_key, entity_type, entity_key, severity, priority, title, summary, is_read, channel, delivery_status, retry_count, max_retries, last_error, created_at) "
                "VALUES ('dup:k1', 'asset', 'a.test', 'High', 'P2', 't', 's', 0, 'in_app', 'recorded_local', 0, 3, '', ?)",
                (now_s,),
            )
        conn.commit()

        r_v6 = run_sqlite_migrations(conn, db_path=db_file, migrations=MIGRATIONS[:6], create_backup=True)
        assert r_v6["applied"] == ["0006_v1_1_hardening_leases_and_constraints"] and r_v6["current_version"] == 6
        assert r_v6["backup_file"] is not None and Path(r_v6["backup_file"]).exists()
        assert conn.execute("SELECT COUNT(*) FROM notifications WHERE dedup_key='dup:k1'").fetchone()[0] == 1

        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO notifications (dedup_key, entity_type, entity_key, severity, priority, title, summary, is_read, channel, delivery_status, retry_count, max_retries, last_error, created_at) "
                "VALUES ('dup:k1', 'asset', 'a.test', 'High', 'P2', 't', 's', 0, 'in_app', 'recorded_local', 0, 3, '', ?)",
                (now_s,),
            )
        tbls = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"scan_leases", "scheduler_leases"}.issubset(tbls)
        scan_cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)").fetchall()}
        assert {"worker_owner", "cancel_requested", "heartbeat_at"}.issubset(scan_cols)
