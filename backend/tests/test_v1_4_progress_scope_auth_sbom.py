"""Drishti v1.4 independent QA tests: auth/me RBAC, scope validation, 14-stage scan
progress, out-of-scope root_domain rejection, legacy progress fallback, SBOM limits."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import AuditLog, Scan
from drishti.core.scope_guard import sign_manifest
from drishti.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
CACHE_DIR = REPO_ROOT / "data" / "cache"
SCOPE_TEMPLATE = REPO_ROOT / "scope.lab.example.yaml"
EXPECTED_SCOPE_ORG = yaml.safe_load(SCOPE_TEMPLATE.read_text(encoding="utf-8"))["org"]
SCOPE_SECRET = "v14-independent-qa-scope-secret-0123456789abcdef"

EXPECTED_14_STAGE_IDS = [
    "scope_validation",
    "s01_discover",
    "s02_attribute_env",
    "s03_api_inventory",
    "s04_tech_cve",
    "s05_third_party",
    "s06_risk_paths",
    "retire_gone_asset_findings",
    "persist_observations",
    "lookalike_watch",
    "s08_diff",
    "remediation_reconciliation",
    "threat_intel_correlation",
    "notification_generation",
]


def _write_scope(
    tmp_path: Path,
    *,
    mutate=None,
    sign: bool = True,
    filename: str = "scope_v14.yaml",
) -> tuple[Path, str]:
    data = yaml.safe_load(SCOPE_TEMPLATE.read_text(encoding="utf-8"))
    data.pop("signature", None)
    if mutate is not None:
        mutate(data)
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / filename
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    if sign:
        sign_manifest(path, SCOPE_SECRET)
    return path, path.read_text(encoding="utf-8")


def _build_app(
    tmp_path: Path,
    monkeypatch,
    *,
    db_name: str = "v14.db",
    auth_enabled: bool = False,
    api_keys_raw: str = "",
    deployment_mode: str = "local_dev",
    scope_path: Path | None = None,
):
    tmp_path.mkdir(parents=True, exist_ok=True)
    if scope_path is None:
        scope_path, _ = _write_scope(tmp_path)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / db_name}",
        scope_file=scope_path,
        scope_secret=SCOPE_SECRET,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=CACHE_DIR,
        llm_provider="none",
        auth_enabled=auth_enabled,
        api_keys_raw=api_keys_raw,
        deployment_mode=deployment_mode,
        cors_origins=("http://localhost:5173",),
        trusted_hosts=("localhost", "127.0.0.1", "testserver"),
        threat_intel_live_enabled=False,
    )
    SessionLocal = get_session_factory(cfg.db_url)
    app = create_app(cfg)

    def _override_db():
        with SessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    return app, SessionLocal, cfg


PERM_KEYS = (
    "can_read",
    "can_submit_feedback",
    "can_ingest_sbom",
    "can_review_threat_matches",
    "can_approve_feedback",
    "can_retrain_models",
    "can_run_scans",
    "can_manage_feeds",
    "can_view_audit",
    "can_manage_schedules",
)

EXPECTED_PERMISSIONS = {
    "viewer": {
        "can_read": True, "can_submit_feedback": False, "can_ingest_sbom": False,
        "can_review_threat_matches": False, "can_approve_feedback": False,
        "can_retrain_models": False, "can_run_scans": False, "can_manage_feeds": False,
        "can_view_audit": False, "can_manage_schedules": False,
    },
    "analyst": {
        "can_read": True, "can_submit_feedback": True, "can_ingest_sbom": True,
        "can_review_threat_matches": True, "can_approve_feedback": False,
        "can_retrain_models": False, "can_run_scans": False, "can_manage_feeds": False,
        "can_view_audit": False, "can_manage_schedules": False,
    },
    "lead_analyst": {
        "can_read": True, "can_submit_feedback": True, "can_ingest_sbom": True,
        "can_review_threat_matches": True, "can_approve_feedback": True,
        "can_retrain_models": True, "can_run_scans": False, "can_manage_feeds": False,
        "can_view_audit": False, "can_manage_schedules": False,
    },
    "admin": {
        "can_read": True, "can_submit_feedback": True, "can_ingest_sbom": True,
        "can_review_threat_matches": True, "can_approve_feedback": True,
        "can_retrain_models": True, "can_run_scans": True, "can_manage_feeds": True,
        "can_view_audit": True, "can_manage_schedules": True,
    },
}


def test_auth_me_local_dev_and_enforced_rbac_matrix_without_secret_leakage(tmp_path: Path, monkeypatch):
    # --- Local development mode (auth disabled): server-derived admin identity, no secrets ---
    app_local, _, _ = _build_app(tmp_path / "local", monkeypatch, db_name="local.db", auth_enabled=False)
    client_local = TestClient(app_local)
    r_local = client_local.get("/auth/me")
    assert r_local.status_code == 200
    local_body = r_local.json()
    assert local_body["principal"] == "local-dev"
    assert local_body["role"] == "admin"
    assert local_body["authenticated"] is False
    assert local_body["auth_enabled"] is False
    assert local_body["deployment_mode"] == "local_dev"
    assert set(local_body["permissions"].keys()) == set(PERM_KEYS)
    assert all(local_body["permissions"].values())
    assert SCOPE_SECRET not in r_local.text

    # --- Auth enabled with all four roles (admin key stored as sha256 hash) ---
    tokens = {
        "viewer": "v14-viewer-token-abc123",
        "analyst": "v14-analyst-token-def456",
        "lead_analyst": "v14-lead-token-ghi789",
        "admin": "v14-admin-token-jkl012",
    }
    admin_hash = "sha256:" + hashlib.sha256(tokens["admin"].encode("utf-8")).hexdigest()
    api_keys = (
        f"viewer:v-viewer:{tokens['viewer']},"
        f"analyst:a-analyst:{tokens['analyst']},"
        f"lead_analyst:l-lead:{tokens['lead_analyst']},"
        f"admin:root-admin:{admin_hash}"
    )
    app_auth, _, _ = _build_app(
        tmp_path / "auth", monkeypatch, db_name="auth.db", auth_enabled=True, api_keys_raw=api_keys
    )
    client = TestClient(app_auth)

    # Missing token -> 401, invalid token -> 401
    r_missing = client.get("/auth/me")
    assert r_missing.status_code == 401
    assert "DRISHTI_API_KEYS" not in r_missing.text
    assert client.get("/auth/me", headers={"Authorization": "Bearer definitely-wrong-token"}).status_code == 401
    assert client.get("/auth/me", headers={"X-API-Key": "also-wrong"}).status_code == 401

    principals = {
        "viewer": "v-viewer",
        "analyst": "a-analyst",
        "lead_analyst": "l-lead",
        "admin": "root-admin",
    }
    for role, token in tokens.items():
        headers = {"Authorization": f"Bearer {token}"} if role != "analyst" else {"X-API-Key": token}
        resp = client.get("/auth/me", headers=headers)
        assert resp.status_code == 200, (role, resp.text)
        body = resp.json()
        assert body["role"] == role
        assert body["principal"] == principals[role]
        assert body["authenticated"] is True
        assert body["auth_enabled"] is True
        assert body["permissions"] == EXPECTED_PERMISSIONS[role]
        # Zero credential / hash / secret leakage
        for leaked in (token, admin_hash, admin_hash.split(":", 1)[1], SCOPE_SECRET):
            assert leaked not in resp.text
        assert not any(
            bad in key.lower() for key in body.keys() for bad in ("secret", "token", "api_key", "hash")
        )

    # Role boundaries enforced by the same backend RBAC dependency
    assert client.get("/audit", headers={"Authorization": f"Bearer {tokens['viewer']}"}).status_code == 403
    assert client.get("/audit", headers={"Authorization": f"Bearer {tokens['admin']}"}).status_code == 200
    assert client.post(
        "/scope/validate",
        headers={"Authorization": f"Bearer {tokens['viewer']}"},
        json={"root_domain": "demobank.test", "mode": "passive_live"},
    ).status_code == 403
    assert client.post(
        "/scope/validate",
        headers={"Authorization": f"Bearer {tokens['analyst']}"},
        json={"root_domain": "demobank.test", "mode": "passive_live"},
    ).status_code == 200
    # Viewer can read /auth/me, cannot trigger scans (admin only)
    assert client.post(
        "/scans",
        headers={"Authorization": f"Bearer {tokens['viewer']}"},
        json={"mode": "fixture", "wait": True},
    ).status_code == 403

    # --- Fail-closed remote deployment with no keys -> 503 ---
    app_remote, _, _ = _build_app(
        tmp_path / "remote",
        monkeypatch,
        db_name="remote.db",
        auth_enabled=True,
        api_keys_raw="",
        deployment_mode="production",
    )
    c_remote = TestClient(app_remote)
    r_remote = c_remote.get("/auth/me")
    assert r_remote.status_code == 503
    assert "DRISHTI_API_KEYS" in r_remote.text
    # Health probes stay public even when auth fails closed
    assert c_remote.get("/health").status_code == 200


def test_scope_status_and_validate_all_manifest_states(tmp_path: Path, monkeypatch):
    # Valid signed manifest configured on the server
    valid_path, valid_yaml = _write_scope(tmp_path)
    signed_data = yaml.safe_load(valid_yaml)
    sig_hex = str(signed_data["signature"])
    assert len(sig_hex) == 64

    app, _, _ = _build_app(tmp_path, monkeypatch, db_name="scope.db", scope_path=valid_path)
    client = TestClient(app)

    # GET /scope/status -> valid, signature value and secret are NOT exposed
    r_status = client.get("/scope/status")
    assert r_status.status_code == 200
    st = r_status.json()
    assert st["valid"] is True
    assert st["status"] == "verified"
    assert st["source"] == "configured_scope_file"
    assert st["signature_present"] is True
    assert "signature" not in st
    assert sig_hex not in r_status.text
    assert SCOPE_SECRET not in r_status.text
    assert st["org"] == EXPECTED_SCOPE_ORG
    assert "demobank.test" in st["domains"]
    assert set(st["techniques"]) >= {"passive", "active_lab"}

    # POST /scope/validate with the signed manifest + authorised domain/mode -> valid
    r_valid = client.post(
        "/scope/validate",
        json={"manifest_yaml": valid_yaml, "root_domain": "demobank.test", "mode": "passive_live"},
    )
    assert r_valid.status_code == 200
    body = r_valid.json()
    assert body["valid"] is True and body["status"] == "verified"
    assert body["source"] == "submitted_manifest"
    assert sig_hex not in r_valid.text and SCOPE_SECRET not in r_valid.text

    # Unsigned manifest -> status "unsigned"
    _, unsigned_yaml = _write_scope(tmp_path, sign=False, filename="unsigned.yaml")
    r_unsigned = client.post("/scope/validate", json={"manifest_yaml": unsigned_yaml, "mode": "passive_live"})
    assert r_unsigned.status_code == 200
    assert r_unsigned.json()["valid"] is False
    assert r_unsigned.json()["status"] == "unsigned"
    assert r_unsigned.json()["signature_present"] is False

    # Tampered manifest (body changed after signing) -> "invalid_signature"
    tampered = yaml.safe_load(valid_yaml)
    tampered["domains"] = list(tampered["domains"]) + ["attacker-added.example"]
    tampered_yaml = yaml.safe_dump(tampered, sort_keys=False)
    r_tampered = client.post("/scope/validate", json={"manifest_yaml": tampered_yaml, "mode": "passive_live"})
    assert r_tampered.status_code == 200
    assert r_tampered.json()["valid"] is False
    assert r_tampered.json()["status"] == "invalid_signature"

    # Expired manifest (validly signed but validity window in the past) -> "expired"
    _, expired_yaml = _write_scope(
        tmp_path,
        mutate=lambda d: (
            d.__setitem__("valid_from", "2020-01-01T00:00:00Z"),
            d.__setitem__("valid_to", "2020-12-31T23:59:59Z"),
        ),
        filename="expired.yaml",
    )
    r_expired = client.post("/scope/validate", json={"manifest_yaml": expired_yaml, "mode": "passive_live"})
    assert r_expired.status_code == 200
    assert r_expired.json()["valid"] is False
    assert r_expired.json()["status"] == "expired"

    # Domain mismatch -> "domain_mismatch"
    r_mismatch = client.post(
        "/scope/validate",
        json={"manifest_yaml": valid_yaml, "root_domain": "evil-out-of-scope.example", "mode": "passive_live"},
    )
    assert r_mismatch.status_code == 200
    mm = r_mismatch.json()
    assert mm["valid"] is False and mm["status"] == "domain_mismatch"
    assert "evil-out-of-scope.example" in mm["error"]

    # Disallowed technique -> "technique_denied" (passive-only manifest + lab mode)
    _, passive_only_yaml = _write_scope(
        tmp_path,
        mutate=lambda d: d.__setitem__("techniques", ["passive"]),
        filename="passive_only.yaml",
    )
    r_tech = client.post(
        "/scope/validate",
        json={"manifest_yaml": passive_only_yaml, "root_domain": "demobank.test", "mode": "lab"},
    )
    assert r_tech.status_code == 200
    assert r_tech.json()["valid"] is False
    assert r_tech.json()["status"] == "technique_denied"

    # Reverse technique mismatch: active_lab-only manifest + passive_live mode
    _, active_only_yaml = _write_scope(
        tmp_path,
        mutate=lambda d: d.__setitem__("techniques", ["active_lab"]),
        filename="active_only.yaml",
    )
    r_tech2 = client.post(
        "/scope/validate",
        json={"manifest_yaml": active_only_yaml, "root_domain": "demobank.test", "mode": "passive_live"},
    )
    assert r_tech2.status_code == 200
    assert r_tech2.json()["valid"] is False
    assert r_tech2.json()["status"] == "technique_denied"


def test_scan_with_org_and_root_domain_persists_14_real_stages_and_rejects_out_of_scope(tmp_path: Path, monkeypatch):
    app, SessionLocal, _ = _build_app(tmp_path, monkeypatch, db_name="progress.db")
    client = TestClient(app)

    # Authorised fixture scan with optional organization + root_domain
    r_scan = client.post(
        "/scans",
        json={
            "mode": "fixture",
            "wait": True,
            "organization": "Demo Bank Ltd",
            "root_domain": "demobank.test",
        },
    )
    assert r_scan.status_code == 200, r_scan.text
    scan_payload = r_scan.json()
    scan_id = int(scan_payload["scan_id"])
    assert scan_payload["status"] == "completed"
    assert scan_payload["mode"] == "fixture"

    r_prog = client.get(f"/scans/{scan_id}/progress")
    assert r_prog.status_code == 200
    prog = r_prog.json()
    assert prog["scan_id"] == scan_id
    assert prog["mode"] == "fixture"
    assert prog["scan_status"] == "completed"
    assert prog["stage_visibility"] == "live_per_stage"
    assert prog["total_stages"] == 14
    assert prog["completed_stages"] == 14
    assert prog["progress_percentage"] == 100
    assert prog["current_stage"] is None
    assert len(prog["stages"]) == 14
    assert [st["id"] for st in prog["stages"]] == EXPECTED_14_STAGE_IDS
    assert [st["index"] for st in prog["stages"]] == list(range(1, 15))

    by_id = {st["id"]: st for st in prog["stages"]}
    for st in prog["stages"]:
        assert st["status"] == "completed"
        assert st["started_at"] and st["finished_at"]
        assert isinstance(st["duration_sec"], (int, float)) and st["duration_sec"] >= 0
        assert isinstance(st["counts"], dict)
        assert st["summary"]
        assert st["error"] is None
    # Real backend counts (not placeholders)
    assert by_id["scope_validation"]["counts"]["authorized_domains"] >= 1
    assert by_id["s01_discover"]["counts"]["assets_discovered"] >= 11
    assert by_id["s02_attribute_env"]["counts"]["shadow_assets"] >= 1
    assert by_id["s03_api_inventory"]["counts"]["apis_discovered"] >= 4
    assert by_id["s04_tech_cve"]["counts"]  # real CVE/OSV counts recorded
    assert by_id["s05_third_party"]["counts"]["dependencies_discovered"] >= 1
    assert by_id["s06_risk_paths"]["counts"]["total_risk"] > 0
    assert "changes_detected" in by_id["s08_diff"]["counts"]
    assert by_id["notification_generation"]["counts"]["notifications_generated"] >= 0
    # Input context persisted and echoed honestly
    ctx = prog["input_context"]
    assert ctx["organization"] == "Demo Bank Ltd"
    assert ctx["root_domain"] == "demobank.test"
    assert ctx["mode"] == "fixture"
    assert ctx["scope_org"] == EXPECTED_SCOPE_ORG
    assert "demobank.test" in ctx["authorized_domains"]

    # Out-of-scope root_domain is REJECTED by ScopeGuard (403 out_of_scope) + audited denial
    r_bad = client.post(
        "/scans",
        json={
            "mode": "fixture",
            "wait": True,
            "organization": "Evil Corp",
            "root_domain": "evil-out-of-scope.example",
        },
    )
    assert r_bad.status_code == 403, r_bad.text
    bad_body = r_bad.json()
    assert bad_body["error_code"] == "out_of_scope"
    assert "evil-out-of-scope.example" in bad_body["detail"]

    with SessionLocal() as db:
        denial = (
            db.query(AuditLog)
            .filter(AuditLog.target == "evil-out-of-scope.example", AuditLog.allowed.is_(False))
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert denial is not None
        assert denial.action == "scan_target_seed"


def test_legacy_scan_progress_is_honestly_legacy_summary_only(tmp_path: Path, monkeypatch):
    app, SessionLocal, _ = _build_app(tmp_path, monkeypatch, db_name="legacy.db")
    client = TestClient(app)
    with SessionLocal() as db:
        legacy_completed = Scan(
            mode="fixture",
            status="completed",
            stats={"assets_discovered": 11, "total_risk": 123.4, "duration_sec": 1.5},
            started_at=datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc),
            finished_at=datetime(2026, 12, 1, 10, 0, 2, tzinfo=timezone.utc),
        )
        legacy_failed = Scan(
            mode="fixture",
            status="failed",
            stats={"error": "Scan failed (RuntimeError). Check server logs for details."},
            started_at=datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc),
            finished_at=datetime(2026, 12, 1, 9, 0, 5, tzinfo=timezone.utc),
        )
        db.add_all([legacy_completed, legacy_failed])
        db.commit()
        db.refresh(legacy_completed)
        db.refresh(legacy_failed)
        completed_id, failed_id = legacy_completed.id, legacy_failed.id

    r_done = client.get(f"/scans/{completed_id}/progress")
    assert r_done.status_code == 200
    p_done = r_done.json()
    assert p_done["stage_visibility"] == "legacy_summary_only"
    assert p_done["stages"] == []  # never fabricates stage timelines
    assert p_done["total_stages"] == 14
    assert p_done["completed_stages"] == 14
    assert p_done["progress_percentage"] == 100
    assert p_done["scan_status"] == "completed"
    assert p_done["current_stage"] is None
    assert p_done["limitation_note"]
    assert "not recorded" in p_done["limitation_note"].lower()

    r_fail = client.get(f"/scans/{failed_id}/progress")
    assert r_fail.status_code == 200
    p_fail = r_fail.json()
    assert p_fail["stage_visibility"] == "legacy_summary_only"
    assert p_fail["stages"] == []
    assert p_fail["total_stages"] == 14
    assert p_fail["completed_stages"] == 0
    assert p_fail["progress_percentage"] is None
    assert p_fail["scan_status"] == "failed"
    assert p_fail["error_details"]

    assert client.get("/scans/999999/progress").status_code == 404
    assert client.get("/scans/0/progress").status_code == 422


def test_sbom_ingest_rejects_over_2mb_with_413_and_malformed_with_422(tmp_path: Path, monkeypatch):
    app, _, _ = _build_app(tmp_path, monkeypatch, db_name="sbom.db")
    client = TestClient(app)

    # > 2 MB payload -> HTTP 413 (server-side payload size guard)
    oversized_payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{"type": "library", "name": "jquery", "version": "3.4.1"}],
        "metadata": {"padding": "A" * 2_100_000},
    }
    r_big = client.post("/sbom/ingest", json={"payload": oversized_payload})
    assert r_big.status_code == 413, r_big.text[:300]
    assert "2" in r_big.json()["detail"]

    # > 2.5 MB request body -> HTTP 413 at request guard before parsing
    huge_body = b'{"payload": {"bomFormat": "CycloneDX", "metadata": {"pad": "' + b"B" * 2_600_000 + b'"}}}'
    r_huge = client.post(
        "/sbom/ingest",
        content=huge_body,
        headers={"Content-Type": "application/json", "Content-Length": str(len(huge_body))},
    )
    assert r_huge.status_code == 413

    # Malformed / unsupported SBOM payloads -> HTTP 422
    for bad in (
        {"payload": {"bomFormat": "UnknownSBOM"}},
        {"payload": {}},
        {"payload": {"bomFormat": "CycloneDX", "components": []}},
        {"payload": {"spdxVersion": "SPDX-2.3", "packages": []}},
        {"payload": "not-a-json-object"},
    ):
        r_bad = client.post("/sbom/ingest", json=bad)
        assert r_bad.status_code == 422, (bad, r_bad.status_code, r_bad.text[:200])

    # Valid SBOM still ingests (201) so the guards did not break the happy path
    good_payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {"type": "application", "bom-ref": "root", "name": "v14-good-app", "version": "1.0.0"},
        },
        "components": [
            {"bom-ref": "jq", "type": "library", "name": "jquery", "version": "3.4.1", "purl": "pkg:npm/jquery@3.4.1"},
        ],
        "dependencies": [{"ref": "root", "dependsOn": ["jq"]}],
    }
    r_good = client.post("/sbom/ingest", json={"payload": good_payload})
    assert r_good.status_code == 201, r_good.text
    doc = r_good.json()
    assert doc["component_count"] == 1
    assert doc["sbom_format"] == "cyclonedx"

    # Cross-check RBAC default local-dev permissions remain non-escalated for auth routes
    r_me = client.get("/auth/me")
    assert r_me.status_code == 200 and r_me.json()["auth_enabled"] is False
