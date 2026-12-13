import json
from pathlib import Path
from fastapi.testclient import TestClient

from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.scope_guard import sign_manifest
from drishti.engines.compliance import REGULATORY_DISCLAIMER
from drishti.main import app
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_cfg(tmp_path: Path) -> Settings:
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-day4-board-brief-secret-32-bytes"
    sign_manifest(test_scope, secret)
    return Settings(
        db_url=f"sqlite:///{tmp_path / 'brief.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
    )


def test_board_brief_empty_state_persisted_reconciliation_historical_and_no_secret_leak(tmp_path: Path):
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
        client = TestClient(app)

        # 1. Empty state before any scans exist
        empty_r = client.get("/board-brief")
        assert empty_r.status_code == 200
        assert empty_r.json()["empty"] is True
        assert empty_r.json()["regulatory_disclaimer"] == REGULATORY_DISCLAIMER

        # 2. Run Scan 1 (baseline) and Scan 2 (+forgotten UAT)
        with SessionLocal() as db:
            s1 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
            s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
            s1_id, s2_id = s1.id, s2.id

        # 3. Latest brief reconciles numerically against /overview (deterministic, offline, llm_used=False)
        ov2 = client.get("/overview", params={"scan_id": s2_id}).json()
        brief2 = client.get("/board-brief").json()

        assert brief2["empty"] is False
        assert brief2["llm_used"] is False
        assert brief2["scan"]["id"] == s2_id
        assert brief2["scan"]["status"] == "completed"
        assert brief2["scan"]["is_historical"] is False
        assert brief2["generated_at"]
        assert brief2["risk_summary"]["total_risk"] == ov2["kpis"]["total_risk"]
        assert brief2["risk_summary"]["assets"] == ov2["kpis"]["assets"]
        assert brief2["risk_summary"]["actionable_findings"] == ov2["kpis"]["actionable_findings"]
        assert brief2["risk_summary"]["severity_counts"]["Critical"] + brief2["risk_summary"]["severity_counts"]["High"] > 0
        assert len(brief2["top_remediations"]) > 0
        assert len(brief2["affected_journeys"]) > 0
        assert len(brief2["third_party_risks"]["top_vendors"]) > 0
        assert len(brief2["notable_changes"]) > 0
        assert brief2["evidence_and_confidence_caveat"]["audit_chain_valid"] is True
        assert brief2["regulatory_disclaimer"] == REGULATORY_DISCLAIMER
        assert "synthetic" in brief2["synthetic_data_disclosure"].lower()

        # 4. Historical Scan 1 brief uses Scan 1 immutable state (fewer assets, no Scan 2 changes)
        brief1 = client.get("/board-brief", params={"scan": s1_id}).json()
        assert brief1["scan"]["id"] == s1_id
        assert brief1["scan"]["is_historical"] is True
        assert brief1["risk_summary"]["assets"] < brief2["risk_summary"]["assets"]
        assert brief1["notable_changes"] == []

        # 5. No secrets or HMAC signing keys leaked anywhere in brief payload
        serialized = json.dumps(brief2)
        assert cfg.scope_secret not in serialized
        assert "signature" not in serialized.lower()
    finally:
        app.dependency_overrides.pop(get_db, None)
