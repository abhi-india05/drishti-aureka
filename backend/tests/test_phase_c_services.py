"""Phase C Tests: Service-Layer Extraction, Overview/BoardBrief Parity & N+1 Query Elimination."""

from pathlib import Path
from sqlalchemy import event

from drishti.core.config import Settings
from drishti.core.db import get_session_factory
from drishti.core.models import Scan
from drishti.core.scope_guard import sign_manifest
from drishti.engines.board_brief import build_board_brief
from drishti.services.overview_service import build_overview_payload
from drishti.services.scan_service import list_scans_payload
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_cfg(tmp_path: Path) -> Settings:
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-phase-c-service-secret-32-bytes"
    sign_manifest(test_scope, secret)
    return Settings(
        db_url=f"sqlite:///{tmp_path / 'phase_c.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
    )


def test_overview_and_board_brief_share_exact_fix_first_and_risk_numbers(tmp_path: Path):
    cfg = _make_cfg(tmp_path)
    SessionLocal = get_session_factory(cfg.db_url)
    with SessionLocal() as db:
        scan = run_full_scan(db, mode="fixture", settings=cfg)
        ov = build_overview_payload(db, requested_sid=scan.id, settings=cfg)
        bb = build_board_brief(db, scan=scan, is_historical=False, settings=cfg)

        assert ov["kpis"]["total_risk"] == bb["risk_summary"]["total_risk"]
        assert ov["kpis"]["assets"] == bb["risk_summary"]["assets"]
        assert ov["kpis"]["actionable_findings"] == bb["risk_summary"]["actionable_findings"]
        # Top 4 Fix-First actions and risk_removed values match identically
        ov_top4 = [(x["action"], x["risk_removed"], x["finding_count"]) for x in ov["fix_first"][:4]]
        bb_top4 = [(x["action"], x["risk_removed"], x["finding_count"]) for x in bb["top_remediations"]]
        assert ov_top4 == bb_top4


def test_list_scans_eliminates_n_plus_1_queries(tmp_path: Path):
    cfg = _make_cfg(tmp_path)
    SessionLocal = get_session_factory(cfg.db_url)
    with SessionLocal() as db:
        for i in range(15):
            db.add(Scan(mode="fixture", status="completed", stats={"n": i}))
        db.commit()

        queries: list[str] = []
        engine = db.get_bind()

        def _count_sql(conn, cursor, statement, parameters, context, executemany):
            queries.append(statement)

        event.listen(engine, "before_cursor_execute", _count_sql)
        try:
            rows = list_scans_payload(db)
        finally:
            event.remove(engine, "before_cursor_execute", _count_sql)

        assert len(rows) == 15
        # Constant 2 SQL queries (scans + DISTINCT entity_observations.scan_id), NOT 1 + 15 = 16!
        assert len(queries) <= 2, f"Expected <=2 SQL queries, executed {len(queries)}"
