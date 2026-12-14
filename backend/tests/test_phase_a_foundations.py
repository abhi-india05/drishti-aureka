"""Phase A Foundations & Reliability Regression Tests (Tasks 2, 3, and 4)."""

from pathlib import Path
from unittest.mock import patch
import pytest
from sqlalchemy.exc import IntegrityError

from drishti.core.config import REPO_ROOT, Settings, get_settings
from drishti.core.db import get_session_factory
from drishti.core.models import Asset, Finding, Scan
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.main import ScanRequest
from drishti.stages.orchestrator import run_full_scan

TEST_REPO_ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------
# TASK 2: Settings lazy environment evaluation
# ------------------------------------------------------------------
def test_settings_evaluates_environment_lazily_and_protects_secrets(monkeypatch, tmp_path: Path):
    # Clear overrides to confirm default paths & types remain intact
    for var in (
        "DRISHTI_DB_URL", "DRISHTI_SCOPE_FILE", "SCOPE_SECRET",
        "DRISHTI_LAB_DIR", "DRISHTI_CACHE_DIR", "DRISHTI_DNS_SERVER",
        "LLM_PROVIDER", "OPENAI_COMPAT_BASE_URL", "OPENAI_COMPAT_API_KEY", "OPENAI_COMPAT_MODEL",
    ):
        monkeypatch.delenv(var, raising=False)

    s_default = get_settings()
    assert isinstance(s_default.scope_file, Path)
    assert isinstance(s_default.lab_dir, Path)
    assert isinstance(s_default.cache_dir, Path)
    assert s_default.scope_file == REPO_ROOT / "scope.yaml"
    assert s_default.lab_dir == REPO_ROOT / "lab"
    assert s_default.cache_dir == REPO_ROOT / "data" / "cache"
    assert s_default.db_url == f"sqlite:///{REPO_ROOT / 'data' / 'drishti.db'}"
    assert s_default.llm_provider == "none"

    # Mutate environment AFTER module import -> new get_settings() must reflect live values
    custom_scope = tmp_path / "custom_scope.yaml"
    custom_lab = tmp_path / "custom_lab"
    custom_cache = tmp_path / "custom_cache"
    secret_v1 = "first-secret-value-at-least-32-bytes-long"
    api_key_v1 = "sk-test-secret-api-key-v1"

    monkeypatch.setenv("DRISHTI_DB_URL", f"sqlite:///{tmp_path / 'one.db'}")
    monkeypatch.setenv("DRISHTI_SCOPE_FILE", str(custom_scope))
    monkeypatch.setenv("DRISHTI_LAB_DIR", str(custom_lab))
    monkeypatch.setenv("DRISHTI_CACHE_DIR", str(custom_cache))
    monkeypatch.setenv("SCOPE_SECRET", secret_v1)
    monkeypatch.setenv("LLM_PROVIDER", "openai_compat")
    monkeypatch.setenv("OPENAI_COMPAT_API_KEY", api_key_v1)
    monkeypatch.setenv("OPENAI_COMPAT_MODEL", "llama3.1:8b")

    s_first = get_settings()
    assert s_first.db_url.endswith("one.db")
    assert isinstance(s_first.scope_file, Path) and s_first.scope_file == custom_scope
    assert isinstance(s_first.lab_dir, Path) and s_first.lab_dir == custom_lab
    assert isinstance(s_first.cache_dir, Path) and s_first.cache_dir == custom_cache
    assert s_first.scope_secret == secret_v1
    assert s_first.llm_provider == "openai_compat"
    assert s_first.llm_api_key == api_key_v1
    assert s_first.llm_model == "llama3.1:8b"

    # Secrets must not appear in repr()
    s_repr = repr(s_first)
    assert secret_v1 not in s_repr
    assert api_key_v1 not in s_repr

    # Mutate again between two Settings instances -> second reflects updated values without affecting first
    secret_v2 = "rotated-secret-value-at-least-32-bytes-long"
    monkeypatch.setenv("SCOPE_SECRET", secret_v2)
    monkeypatch.setenv("DRISHTI_DB_URL", f"sqlite:///{tmp_path / 'two.db'}")

    s_second = Settings()
    assert s_second.scope_secret == secret_v2
    assert s_second.db_url.endswith("two.db")
    assert s_first.scope_secret == secret_v1


# ------------------------------------------------------------------
# TASK 3: Failed scan transaction rollback & sanitized error persistence
# ------------------------------------------------------------------
def test_failed_scan_rolls_back_broken_db_transaction_and_persists_failed_status(tmp_path: Path):
    test_scope = tmp_path / "scope.yaml"
    template_scope = TEST_REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = TEST_REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-phase-a-rollback-secret-32-bytes"
    sign_manifest(test_scope, secret)

    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'rollback_scan.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=TEST_REPO_ROOT / "lab",
        cache_dir=TEST_REPO_ROOT / "data" / "cache",
        llm_provider="none",
    )
    SessionLocal = get_session_factory(cfg.db_url)

    def _trigger_fk_integrity_error(ctx):
        # Insert an orphan Finding referencing a nonexistent asset_id=999999 under PRAGMA foreign_keys=ON.
        # Flushing raises IntegrityError and leaves the SQLAlchemy session requiring rollback!
        ctx.db.add(
            Finding(
                kind="cve",
                asset_id=999999,
                title="Simulated FK violation /sensitive/internal/path/secret.sql",
                first_seen_scan=ctx.scan_id,
                last_seen_scan=ctx.scan_id,
                status="active",
            )
        )
        ctx.db.flush()

    with SessionLocal() as db:
        with patch("drishti.stages.orchestrator.s04_tech_cve.run", side_effect=_trigger_fk_integrity_error):
            # Must raise the original IntegrityError (NOT PendingRollbackError!)
            with pytest.raises(IntegrityError):
                run_full_scan(db, mode="fixture", settings=cfg)

    # Open a brand-new session to confirm the persisted post-failure database state
    with SessionLocal() as db:
        scans = db.query(Scan).all()
        assert len(scans) == 1
        failed = scans[0]
        assert failed.status == "failed"
        assert failed.finished_at is not None
        assert failed.stats["error_code"] == "scan_execution_failed"
        assert failed.stats["error_type"] == "IntegrityError"
        # Raw SQL / internal path strings must NOT leak into public scan.stats
        assert "/sensitive/internal/path" not in str(failed.stats)
        assert "FOREIGN KEY" not in str(failed.stats)

        # Earlier committed stage (s01_discover) was NOT rolled back
        assert db.query(Asset).count() > 0

        # Audit chain written before the failure remains intact and cryptographically valid
        chain = verify_audit_chain(db)
        assert chain["valid"] is True
        assert chain["entries"] > 0


# ------------------------------------------------------------------
# TASK 4: ScanRequest Pydantic model unit check
# ------------------------------------------------------------------
def test_scan_request_model_allows_only_explicit_modes():
    assert ScanRequest().mode == "lab"
    assert ScanRequest(mode="lab").mode == "lab"
    assert ScanRequest(mode="passive_live").mode == "passive_live"
    assert ScanRequest(mode="fixture", fixture_extra_forgotten=True).mode == "fixture"

    for invalid in ("unknown", "LAB", "active_lab", "", None):
        with pytest.raises(Exception):
            ScanRequest(mode=invalid)  # type: ignore[arg-type]
