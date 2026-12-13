from pathlib import Path
from drishti.bench.evaluate import run_benchmark
from drishti.core.config import Settings
from drishti.core.db import get_session_factory
from drishti.core.models import ChangeEvent, Evidence, Finding
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_full_e2e_scan_benchmark_and_diff(tmp_path: Path):
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    test_secret = "drishti-e2e-test-secret-material-32-bytes"
    sign_manifest(test_scope, test_secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'e2e.db'}",
        scope_file=test_scope,
        scope_secret=test_secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
    )
    SessionLocal = get_session_factory(cfg.db_url)
    with SessionLocal() as db:
        # Scan 1 (baseline)
        s1 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=False)
        assert s1.status == "completed"
        assert verify_audit_chain(db)["valid"] is True

        # Evidence-first invariant: every finding has >=1 evidence row
        findings = db.query(Finding).all()
        assert len(findings) > 0
        for f in findings:
            ev_count = db.query(Evidence).filter(Evidence.subject_type == "finding", Evidence.subject_id == f.id).count()
            assert ev_count >= 1, f"Finding {f.id} missing evidence!"

        # Drishti Bench checks
        bench = run_benchmark(db, cfg.lab_dir)
        by_id = {m["id"]: m for m in bench["metrics"]}
        assert by_id["M1"]["value"] >= 0.95
        assert by_id["M3"]["value"] >= 0.80
        assert by_id["M5"]["value"] >= 0.90
        assert by_id["M6"]["value"] >= 0.80
        assert by_id["M7"]["value"] >= 0.90
        assert by_id["M8"]["value"] >= 0.60
        assert by_id["M9"]["value"] >= 0.95
        assert by_id["M10"]["value"] >= 0.90

        # Scan 2 (Continuous Monitoring Diff with forgotten UAT asset)
        s2 = run_full_scan(db, mode="fixture", settings=cfg, fixture_extra_forgotten=True)
        assert s2.status == "completed"
        changes = db.query(ChangeEvent).filter(ChangeEvent.scan_id == s2.id).all()
        assert any(c.entity_key == "uat-forgotten.demobank.test" and c.event_type == "NEW" for c in changes)
        bench2 = run_benchmark(db, cfg.lab_dir)
        by_id2 = {m["id"]: m for m in bench2["metrics"]}
        assert by_id2["M12"]["value"] == 1.0
        assert by_id2["M12"]["passed"] is True
        assert by_id2["M13"]["applicable"] is False  # fixture runtime is not a lab timing result
