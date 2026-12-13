from pathlib import Path
from fastapi.testclient import TestClient

from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import (
    AnalystFeedback, Asset, AttributionModelVersion, AuditLog, EntityObservation, Evidence, Finding,
)
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.engines.attribution import AttributionModel, evaluate_candidate_for_promotion
from drishti.main import app
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_cfg(tmp_path: Path) -> Settings:
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-day2-feedback-test-secret-32-bytes"
    sign_manifest(test_scope, secret)
    return Settings(
        db_url=f"sqlite:///{tmp_path / 'day2.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        llm_provider="none",
    )


def test_deterministic_retraining_dataset_construction_and_exclusions():
    lab_pos = [
        [0, 0, 1, 0, 1, 0, 1, 0.2968],
        [1, 1, 1, 0, 1, 0, 1, 0.5393],
        [0, 0, 0, 0, 0, 0, 1, 0.4599],
        [0, 0, 1, 0, 0, 0, 1, 0.4696],
        [1, 1, 1, 1, 1, 1, 1, 0.5463],
        [0, 0, 0, 0, 0, 0, 1, 0.4599],
        [1, 1, 1, 0, 1, 0, 1, 0.5899],
        [0, 0, 1, 0, 0, 0, 1, 0.4599],
        [1, 1, 1, 0, 1, 0, 1, 0.4874],
        [1, 1, 1, 1, 1, 0, 1, 0.6548],
    ]
    mixed_feedback = [
        {"id": 1, "entity_key": "kyc-partner.demobank.test", "label": "confirmed", "status": "approved", "features": [1, 1, 1, 1, 1, 1, 1, 0.80]},
        # Duplicate entity -> deduplicated
        {"id": 2, "entity_key": "kyc-partner.demobank.test", "label": "confirmed", "status": "approved", "features": [1, 1, 1, 1, 1, 1, 1, 0.80]},
        # Unapproved pending_review -> excluded
        {"id": 3, "entity_key": "pending.demobank.test", "label": "confirmed", "status": "pending_review", "features": [1, 0, 1, 0, 1, 0, 1, 0.60]},
        # Uncertain label -> excluded from binary training
        {"id": 4, "entity_key": "uncertain.demobank.test", "label": "uncertain", "status": "approved", "features": [0, 0, 1, 0, 1, 0, 1, 0.40]},
        # Malformed vector -> excluded
        {"id": 5, "entity_key": "badvec.demobank.test", "label": "rejected", "status": "approved", "features": [1.0, 2.0]},
        # Valid approved rejected sample -> included
        {"id": 6, "entity_key": "decoy.other.test", "label": "rejected", "status": "approved", "features": [0, 0, 0, 0, 1, 0, 0, 0.25]},
    ]

    m1 = AttributionModel(seed=42)
    res1 = m1.fit_synthetic_and_evaluate(lab_pos, feedback_samples=mixed_feedback)
    m2 = AttributionModel(seed=42)
    res2 = m2.fit_synthetic_and_evaluate(lab_pos, feedback_samples=mixed_feedback)

    assert res1["dataset_version"] == res2["dataset_version"]
    assert res1["f1"] == res2["f1"]
    assert res1["ece"] == res2["ece"]
    assert m1.to_artifact_dict() == m2.to_artifact_dict()

    prov = res1["training_provenance"]
    assert prov["feedback_row_count"] == 2
    assert prov["excluded_feedback_count"] == 4
    assert prov["feedback_ids"] == [2, 6]

    # JSON artifact round-trip reproduces exact predictions
    restored = AttributionModel.from_artifact_dict(m1.to_artifact_dict())
    sample = [1, 1, 1, 1, 1, 0, 1, 0.72]
    assert m1.score_and_explain(sample) == restored.score_and_explain(sample)


def test_candidate_evaluation_promotion_and_rejection_logic():
    baseline = {"f1": 0.93, "ece": 0.08}
    good = evaluate_candidate_for_promotion({"f1": 0.94, "ece": 0.07}, baseline)
    assert good["promoted"] is True and good["status"] == "promoted"

    bad_f1 = evaluate_candidate_for_promotion({"f1": 0.82, "ece": 0.07}, baseline)
    assert bad_f1["promoted"] is False and bad_f1["status"] == "rejected"
    assert "PRD M2 threshold" in bad_f1["rejection_reason"]

    bad_ece = evaluate_candidate_for_promotion({"f1": 0.94, "ece": 0.19}, baseline)
    assert bad_ece["promoted"] is False and bad_ece["status"] == "rejected"
    assert "PRD M11 threshold" in bad_ece["rejection_reason"]


def test_full_feedback_review_audit_retrain_promotion_rejection_and_restart_e2e(tmp_path: Path):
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
        with SessionLocal() as db:
            scan1 = run_full_scan(db, mode="fixture", settings=cfg)
            assert scan1.status == "completed"
            kyc = db.query(Asset).filter(Asset.fqdn == "kyc-partner.demobank.test").one()
            www = db.query(Asset).filter(Asset.fqdn == "www.demobank.test").one()
            assert kyc.is_shadow is True
            assert kyc.attribution_model_version == "synthetic-baseline"
            kyc_obs = (
                db.query(EntityObservation)
                .filter_by(scan_id=scan1.id, entity_type="asset", entity_id=kyc.id)
                .one()
            )
            www_finding = db.query(Finding).filter_by(asset_id=www.id).first()
            kyc_ev_before = db.query(Evidence).filter_by(subject_type="asset", subject_id=kyc.id).count()
            kyc_id, www_id, obs_id = kyc.id, www.id, kyc_obs.id
            www_finding_id = www_finding.id if www_finding else None

        client = TestClient(app)

        # 1. Invalid payload rejected (422)
        assert client.post("/feedback", json={"asset_id": kyc_id, "label": "invalid_choice"}).status_code == 422

        # 2. Cross-entity reference rejected (422)
        if www_finding_id is not None:
            cross_r = client.post(
                "/feedback",
                json={"asset_id": kyc_id, "label": "confirmed", "finding_id": www_finding_id},
            )
            assert cross_r.status_code == 422

        # 3. Retraining unavailable with 0 approved feedback (400)
        no_fb = client.post("/models/attribution/retrain", json={"reviewer": "secops"})
        assert no_fb.status_code == 400
        assert "Retraining unavailable" in no_fb.json()["detail"]

        # 4. Submit raw pending_review feedback with corrected label, reason, note, observation_id
        r_pend = client.post(
            "/feedback",
            json={
                "asset_id": kyc_id,
                "label": "confirmed",
                "corrected_label": "owned_partner_kyc",
                "reason": "Verified with Retail IT CMDB",
                "note": "Partner eKYC subdomain owned by bank",
                "reviewer": "analyst-1",
                "status": "pending_review",
                "observation_id": obs_id,
            },
        )
        assert r_pend.status_code == 201
        fb1 = r_pend.json()
        assert fb1["status"] == "pending_review"
        assert fb1["original_prediction"] == "owned_shadow"
        assert fb1["corrected_label"] == "owned_partner_kyc"
        assert fb1["model_version_at_prediction"] == "synthetic-baseline"

        # 5. Duplicate submission rejected (409)
        r_dup = client.post(
            "/feedback",
            json={
                "asset_id": kyc_id,
                "label": "confirmed",
                "corrected_label": "owned_partner_kyc",
                "reason": "Verified with Retail IT CMDB",
                "note": "Partner eKYC subdomain owned by bank",
                "reviewer": "analyst-1",
                "status": "pending_review",
            },
        )
        assert r_dup.status_code == 409

        # 6. Pending feedback does NOT yet qualify for training
        still_no = client.post("/models/attribution/retrain", json={"min_feedback_samples": 1})
        assert still_no.status_code == 400

        # 7. Approve feedback #1 via review endpoint
        rev1 = client.patch(
            f"/feedback/{fb1['id']}/review",
            json={"status": "approved", "reviewer": "lead-1", "note": "Approved for training"},
        )
        assert rev1.status_code == 200
        assert rev1.json()["status"] == "approved"

        # 8. Submit uncertain feedback + rejected feedback (approved) on another asset
        r_unc = client.post(
            "/feedback",
            json={"asset_id": www_id, "label": "uncertain", "note": "Needs owner check", "status": "approved"},
        )
        assert r_unc.status_code == 201

        # 9. Retrieve filtered feedback & per-asset history
        filtered = client.get("/feedback", params={"status": "approved", "decision": "confirmed", "limit": 10, "offset": 0}).json()
        assert filtered["total"] == 1
        assert filtered["items"][0]["id"] == fb1["id"]

        asset_hist = client.get(f"/assets/{kyc_id}/feedback").json()
        assert asset_hist["total"] == 1
        assert asset_hist["asset"]["analyst_label"] == "confirmed"

        # 10. Candidate REJECTION gate (impossibly high min_f1=0.9999 rejects candidate, preserves baseline)
        rej = client.post(
            "/models/attribution/retrain",
            json={"reviewer": "lead-1", "min_feedback_samples": 1, "min_f1": 0.9999, "max_ece": 0.0001},
        )
        assert rej.status_code == 200
        rej_data = rej.json()
        assert rej_data["version_tag"] == "attr-v1"
        assert rej_data["promotion_status"] == "rejected"
        assert rej_data["is_active"] is False
        assert rej_data["rejection_reason"] != ""

        # 11. Candidate PROMOTION gate under PRD thresholds (attr-v2 promoted, attr-v1 remains in history)
        promo = client.post(
            "/models/attribution/retrain",
            json={"reviewer": "lead-1", "min_feedback_samples": 1},
        )
        assert promo.status_code == 200
        promo_data = promo.json()
        assert promo_data["version_tag"] == "attr-v2"
        assert promo_data["promotion_status"] == "promoted"
        assert promo_data["is_active"] is True
        assert promo_data["feedback_row_count"] == 1
        assert promo_data["dataset_version"].startswith("ds-")

        models_state = client.get("/models/attribution").json()
        assert models_state["active"]["version_tag"] == "attr-v2"
        assert len(models_state["versions"]) == 2
        assert sum(1 for v in models_state["versions"] if v["is_active"]) == 1

        # 12. Simulate API restart with fresh DB session: feedback, models, historical observations & audit chain persist
        with SessionLocal() as db:
            # Historical Scan 1 observation & original evidence were NEVER overwritten
            obs_after = db.get(EntityObservation, obs_id)
            assert obs_after.snapshot["is_shadow"] is True
            assert db.query(Evidence).filter_by(subject_type="asset", subject_id=kyc_id).count() == kyc_ev_before

            # Scan 2 uses promoted attr-v2 and records attribution_model_version on assets
            scan2 = run_full_scan(db, mode="fixture", settings=cfg)
            assert scan2.status == "completed"
            assert scan2.stats["attribution_model_version"] == "attr-v2"
            kyc2 = db.query(Asset).filter(Asset.fqdn == "kyc-partner.demobank.test").one()
            assert kyc2.attribution_model_version == "attr-v2"
            assert kyc2.in_inventory is True
            assert kyc2.is_shadow is False

            # Audit log contains feedback, review, skip, start, complete, reject, promote & chain verifies valid
            actions = {r.action for r in db.query(AuditLog).all()}
            assert {
                "analyst_feedback_confirmed",
                "analyst_feedback_review",
                "attribution_retrain_skipped",
                "attribution_retrain_started",
                "attribution_retrain_completed",
                "attribution_model_rejected",
                "attribution_model_promoted",
            }.issubset(actions)
            assert verify_audit_chain(db)["valid"] is True

        # 13. /audit must NOT leak raw HMAC signature
        audit_resp = client.get("/audit").json()
        assert "<hmac-sha256-verified>" in audit_resp["scope_manifest"] or "signature" not in audit_resp["scope_manifest"]
    finally:
        app.dependency_overrides.pop(get_db, None)
