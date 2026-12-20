#!/usr/bin/env python3
"""Repeatable 100% Offline AU Bank Hackathon Demo Runner (Acts 1–8)."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from drishti.core.config import Settings
from drishti.core.db import get_session_factory
from drishti.core.models import Finding, ThreatMatch
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.engines.board_brief import build_board_brief
from drishti.services.integration_service import dispatch_integration_event
from drishti.services.remediation_service import upsert_finding_remediation
from drishti.services.sbom_service import ingest_demo_sbom_fixture
from drishti.services.threat_intel_ingestion import sync_enabled_feeds
from drishti.services.threat_intel_service import correlate_threat_intelligence, review_threat_match
from drishti.stages.orchestrator import run_full_scan


def main() -> int:
    demo_dir = REPO_ROOT / "data" / "demo_run"
    demo_dir.mkdir(parents=True, exist_ok=True)
    db_file = demo_dir / "drishti_demo.db"
    if db_file.exists():
        db_file.unlink()

    scope_file = demo_dir / "scope_demo.yaml"
    scope_file.write_text((REPO_ROOT / "scope.lab.example.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    demo_secret = "drishti-offline-demo-signing-secret-32-bytes"
    sign_manifest(scope_file, demo_secret)

    cfg = Settings(
        db_url=f"sqlite:///{db_file}", scope_file=scope_file, scope_secret=demo_secret,
        lab_dir=REPO_ROOT / "lab", cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none", threat_intel_live_enabled=False,
    )
    SessionLocal = get_session_factory(cfg.db_url)

    with SessionLocal() as db:
        s1 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
        s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
        # Capture scalar IDs while the session is still open: later session queries
        # expire ORM attributes, so reading s1.id/s2.id after the with-block would
        # raise DetachedInstanceError.
        s1_id, s2_id = s1.id, s2.id
        sbom = ingest_demo_sbom_fixture(db, settings=cfg, actor="demo-analyst")
        feeds = sync_enabled_feeds(db, settings=cfg, trigger_mode="manual", actor="demo-analyst")
        corr = correlate_threat_intelligence(db, settings=cfg, scan_id=s2.id)

        first_match = db.query(ThreatMatch).order_by(ThreatMatch.business_relevance_score.desc()).first()
        reviewed = review_threat_match(db, first_match.id, disposition="confirmed", reason="Verified in offline demo", actor="demo-analyst") if first_match else None
        kev_finding = db.query(Finding).filter_by(cve_id="CVE-2021-41773").first()
        rem = upsert_finding_remediation(db, kev_finding.id, assignee="secops@demobank.test", owner_team="Core Infra", status="in_progress", evidence_note="Upgrade Apache scheduled in CHG-2026-01", actor="demo-analyst") if kev_finding else None
        siem = dispatch_integration_event(db, connector_key="siem_local_test", dedup_key=f"demo:scan:{s2.id}:threat_intel", event_type="threat_match.confirmed", entity_type="asset", entity_key="legacy.demobank.test", severity="Critical", summary="Confirmed synthetic threat match and KEV exposure on legacy.demobank.test", settings=cfg, actor="demo-analyst")
        brief = build_board_brief(db, scan=s2, is_historical=False, settings=cfg)
        audit = verify_audit_chain(db)

    print(json.dumps({
        "demo_db": str(db_file), "scans": [s1_id, s2_id], "sbom": sbom,
        "feeds_synced": [f["source"]["source_key"] for f in feeds], "correlation": corr,
        "reviewed_match_id": reviewed["id"] if reviewed else None,
        "remediation_status": rem["status"] if rem else None,
        "siem_test_delivery": siem["delivery"]["delivery_status"],
        "board_brief_kpis": brief["risk_summary"],
        "board_brief_ti": brief["threat_intelligence_summary"],
        "board_brief_sbom": brief["supply_chain_sbom_summary"],
        "audit_chain": audit,
    }, indent=2))
    # Release pooled SQLite file handles before removing the disposable demo
    # directory (required on Windows); never touch data/drishti.db or any other
    # user/persistent data.
    bind = getattr(SessionLocal, "kw", {}).get("bind")
    if bind is not None:
        bind.dispose()
    shutil.rmtree(demo_dir, ignore_errors=True)
    return 0 if audit["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
