import ipaddress
from sqlalchemy.orm import Session
from drishti.core.audit_helper import append_audit_event
from drishti.core.models import AnalystFeedback, Asset, AttributionModelVersion
from drishti.engines.attribution import (
    AttributionModel,
    FEATURE_NAMES,
    PRD_MAX_CALIBRATION_ECE,
    PRD_MIN_ATTRIBUTION_F1,
    compute_tfidf_similarities,
    evaluate_candidate_for_promotion,
    extract_attribution_features,
)

DEFAULT_MIN_FEEDBACK_FOR_RETRAIN = 2


class RetrainingUnavailableError(ValueError):
    """Raised when minimum approved feedback prerequisites are not met."""


def compute_asset_feature_vectors(
    assets: list[Asset],
    org_name: str,
    primary_domains: list[str],
) -> tuple[dict[int, list[float]], list[list[float]], list[str]]:
    """Computes consistent 8-feature attribution vectors shared by scanning, feedback snapshots, and retraining.

    Returns ``(features_by_asset_id, positive_feature_rows, positive_entity_keys)``
    where the keys align positionally with the positive rows so that analyst
    feedback can supersede its matching synthetic exemplar.
    """
    asset_dicts = [
        {
            "id": a.id,
            "fqdn": a.fqdn,
            "ip": a.ip,
            "cert_info": a.cert_info,
            "http_meta": a.http_meta,
            "in_inventory": a.in_inventory,
        }
        for a in assets
    ]
    known_assets = [a for a in asset_dicts if a["in_inventory"]]
    known_fqdns = {a["fqdn"] for a in known_assets}
    known_subnets: set[str] = set()
    known_analytics: set[str] = set()
    known_links: set[str] = set()
    known_sans: set[str] = set()

    for a in known_assets:
        if a["ip"]:
            try:
                known_subnets.add(str(ipaddress.ip_network(f"{a['ip']}/24", strict=False)))
            except ValueError:
                pass
        meta_an = (a["http_meta"] or {}).get("meta", {}).get("analytics-id")
        if meta_an:
            known_analytics.add(meta_an)
        for lnk in (a["http_meta"] or {}).get("links", []):
            known_links.add(lnk)
        for s in (a["cert_info"] or {}).get("sans", []):
            known_sans.add(s.lower())

    sims = compute_tfidf_similarities(asset_dicts, known_fqdns)
    feats_by_id: dict[int, list[float]] = {}
    pos_features: list[list[float]] = []
    pos_keys: list[str] = []

    for a in asset_dicts:
        fvec = extract_attribution_features(
            a,
            org_name,
            primary_domains,
            known_subnets,
            known_analytics,
            known_links,
            known_sans,
            centroid_sim=sims.get(a["fqdn"], 0.0),
        )
        feats_by_id[a["id"]] = fvec
        if a["in_inventory"]:
            pos_features.append(fvec)
            pos_keys.append(str(a["fqdn"]).strip().lower())

    return feats_by_id, pos_features, pos_keys


def get_active_attribution_model(
    db: Session,
) -> tuple[AttributionModel | None, AttributionModelVersion | None]:
    row = (
        db.query(AttributionModelVersion)
        .filter(
            AttributionModelVersion.is_active.is_(True),
            AttributionModelVersion.promotion_status == "promoted",
        )
        .order_by(AttributionModelVersion.id.desc())
        .first()
    )
    if row is None or not row.artifact_json:
        return None, None
    return AttributionModel.from_artifact_dict(row.artifact_json), row


def serialize_model_version(row: AttributionModelVersion) -> dict:
    return {
        "id": row.id,
        "version_tag": row.version_tag,
        "trained_at": row.trained_at.isoformat() if row.trained_at else None,
        "dataset_version": row.dataset_version or "",
        "base_synthetic_count": row.base_synthetic_count,
        "feedback_row_count": row.feedback_row_count,
        "feedback_ids": row.feedback_ids or [],
        "cv_strategy": row.cv_strategy,
        "training_params": row.training_params or {},
        "threshold": row.threshold,
        "promotion_status": row.promotion_status or "promoted",
        "rejection_reason": row.rejection_reason or "",
        "is_active": bool(row.is_active),
        "audit_log_id": row.audit_log_id,
        "metrics": row.metrics or {},
        "baseline_metrics": row.baseline_metrics or {},
    }


def list_attribution_models(db: Session) -> list[dict]:
    rows = db.query(AttributionModelVersion).order_by(AttributionModelVersion.id.desc()).all()
    return [serialize_model_version(r) for r in rows]


def get_retraining_readiness(
    db: Session,
    min_feedback_samples: int = DEFAULT_MIN_FEEDBACK_FOR_RETRAIN,
) -> dict:
    """Reports valid approved feedback readiness before running a retraining job."""
    rows = (
        db.query(AnalystFeedback)
        .filter(AnalystFeedback.subject_type == "asset")
        .order_by(AnalystFeedback.id.asc())
        .all()
    )
    dedup_valid: dict[str, AnalystFeedback] = {}
    pending_count = 0
    uncertain_count = 0
    for r in rows:
        if r.status == "pending_review":
            pending_count += 1
        if r.label == "uncertain":
            uncertain_count += 1
            continue
        if (
            r.status == "approved"
            and r.label in ("confirmed", "rejected")
            and isinstance(r.feature_snapshot, list)
            and len(r.feature_snapshot) == len(FEATURE_NAMES)
        ):
            dedup_valid[r.entity_key.lower()] = r

    valid_count = len(dedup_valid)
    ready = valid_count >= min_feedback_samples
    return {
        "ready": ready,
        "approved_valid_feedback_count": valid_count,
        "min_required_feedback_count": min_feedback_samples,
        "pending_review_count": pending_count,
        "uncertain_excluded_count": uncertain_count,
        "message": (
            f"Ready to retrain with {valid_count} approved feedback record(s)."
            if ready
            else (
                f"Retraining unavailable: at least {min_feedback_samples} unique approved "
                f"confirmed/rejected feedback records are required (currently {valid_count}; "
                f"{pending_count} pending review)."
            )
        ),
    }


def retrain_and_persist_attribution_model(
    db: Session,
    org_name: str,
    primary_domains: list[str],
    reviewer: str = "analyst",
    *,
    min_feedback_samples: int = DEFAULT_MIN_FEEDBACK_FOR_RETRAIN,
    min_f1: float = PRD_MIN_ATTRIBUTION_F1,
    max_ece: float = PRD_MAX_CALIBRATION_ECE,
) -> dict:
    """Controlled, reproducible retraining workflow:
    1. Verifies minimum valid approved feedback requirements.
    2. Audits retraining_started.
    3. Evaluates candidate vs baseline under entity-isolated StratifiedGroupKFold.
    4. Promotes candidate ONLY if PRD M2/M11 & non-regression gates pass; otherwise
       persists rejected candidate record and preserves the existing active model.
    """
    readiness = get_retraining_readiness(db, min_feedback_samples=min_feedback_samples)
    if not readiness["ready"]:
        append_audit_event(
            db,
            action="attribution_retrain_skipped",
            target="attribution_model",
            technique="internal_ml",
            allowed=False,
            reason=f"reviewer={reviewer}; {readiness['message']}",
            commit=True,
        )
        raise RetrainingUnavailableError(readiness["message"])

    next_num = db.query(AttributionModelVersion).count() + 1
    version_tag = f"attr-v{next_num}"

    append_audit_event(
        db,
        action="attribution_retrain_started",
        target=version_tag,
        technique="internal_ml",
        allowed=True,
        reason=f"reviewer={reviewer}; approved_feedback={readiness['approved_valid_feedback_count']}",
        commit=True,
    )

    try:
        assets = db.query(Asset).filter(Asset.status == "active").all()
        _, pos_features, pos_keys = compute_asset_feature_vectors(assets, org_name, primary_domains)

        # Baseline: current active promoted model metrics, or fresh synthetic baseline
        _, active_row = get_active_attribution_model(db)
        if active_row is not None and active_row.metrics:
            baseline_metrics = dict(active_row.metrics)
        else:
            baseline_metrics = AttributionModel(threshold=0.65).fit_synthetic_and_evaluate(pos_features)

        all_feedback_rows = (
            db.query(AnalystFeedback)
            .filter(AnalystFeedback.subject_type == "asset")
            .order_by(AnalystFeedback.id.asc())
            .all()
        )
        feedback_payload = [
            {
                "id": r.id,
                "entity_key": r.entity_key,
                "label": r.label,
                "status": r.status,
                "features": r.feature_snapshot or [],
            }
            for r in all_feedback_rows
        ]

        candidate_model = AttributionModel(threshold=0.65)
        candidate_metrics = candidate_model.fit_synthetic_and_evaluate(
            pos_features, feedback_samples=feedback_payload, positive_keys=pos_keys
        )
        prov = candidate_metrics.get("training_provenance", {})

        eval_decision = evaluate_candidate_for_promotion(
            candidate_metrics,
            baseline_metrics,
            min_f1=min_f1,
            max_ece=max_ece,
        )
        promoted = eval_decision["promoted"]

        append_audit_event(
            db,
            action="attribution_retrain_completed",
            target=version_tag,
            technique="internal_ml",
            allowed=True,
            reason=(
                f"dataset={prov.get('dataset_version')}; f1={candidate_metrics.get('f1')}; "
                f"ece={candidate_metrics.get('ece')}; decision={eval_decision['status']}"
            ),
            commit=False,
        )

        decision_audit = append_audit_event(
            db,
            action="attribution_model_promoted" if promoted else "attribution_model_rejected",
            target=version_tag,
            technique="internal_ml",
            allowed=promoted,
            reason=(
                f"reviewer={reviewer}; promoted; f1={candidate_metrics.get('f1')}; ece={candidate_metrics.get('ece')}"
                if promoted
                else f"reviewer={reviewer}; rejected: {eval_decision['rejection_reason']}"
            ),
            commit=False,
        )

        if promoted:
            db.query(AttributionModelVersion).filter(
                AttributionModelVersion.is_active.is_(True)
            ).update({AttributionModelVersion.is_active: False})

        row = AttributionModelVersion(
            version_tag=version_tag,
            dataset_version=str(prov.get("dataset_version", "")),
            base_synthetic_count=int(prov.get("base_synthetic_count", 0)),
            feedback_row_count=int(prov.get("feedback_row_count", 0)),
            feedback_ids=list(prov.get("feedback_ids", [])),
            cv_strategy=str(candidate_metrics.get("cv_strategy", "StratifiedGroupKFold")),
            training_params=dict(candidate_metrics.get("training_params", {})),
            metrics={**candidate_metrics, "evaluation_decision": eval_decision},
            baseline_metrics={
                "f1": baseline_metrics.get("f1"),
                "ece": baseline_metrics.get("ece"),
                "precision": baseline_metrics.get("precision"),
                "recall": baseline_metrics.get("recall"),
            },
            threshold=float(candidate_model.threshold),
            artifact_json=candidate_model.to_artifact_dict(),
            promotion_status=eval_decision["status"],
            rejection_reason=eval_decision["rejection_reason"],
            is_active=promoted,
            audit_log_id=decision_audit.id,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return serialize_model_version(row)
    except Exception as exc:
        db.rollback()
        append_audit_event(
            db,
            action="attribution_retrain_failed",
            target=version_tag,
            technique="internal_ml",
            allowed=False,
            reason=f"reviewer={reviewer}; error={type(exc).__name__}: {str(exc)[:150]}",
            commit=True,
        )
        raise
