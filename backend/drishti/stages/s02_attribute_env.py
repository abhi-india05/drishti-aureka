from drishti.core.confidence import add_evidence
from drishti.core.models import AnalystFeedback, Asset, Finding
from drishti.engines.attribution import AttributionModel
from drishti.engines.env_cls import EnvironmentClassifier
from drishti.engines.graph_risk import assign_criticality_and_journeys, load_yaml_safe
from drishti.engines.model_registry import (
    compute_asset_feature_vectors,
    get_active_attribution_model,
)
from drishti.stages.context import ScanContext


def run(ctx: ScanContext) -> dict:
    assets = ctx.db.query(Asset).filter(Asset.status == "active").all()
    if not assets:
        return {}

    cj_cfg = load_yaml_safe(ctx.settings.cache_dir / "criticality_journeys.yaml")

    approved_fb_by_key = {
        r.entity_key.lower(): r
        for r in ctx.db.query(AnalystFeedback)
        .filter(
            AnalystFeedback.subject_type == "asset",
            AnalystFeedback.status == "approved",
        )
        .order_by(AnalystFeedback.id.asc())
        .all()
    }
    for a in assets:
        fb = approved_fb_by_key.get(a.fqdn.lower())
        if fb is not None:
            a.analyst_label = fb.label
            if fb.label == "confirmed":
                a.in_inventory = True

    feats_by_id, pos_features, pos_keys = compute_asset_feature_vectors(
        assets, ctx.guard.org, ctx.guard.domains
    )

    persisted_model, persisted_row = get_active_attribution_model(ctx.db)
    if persisted_model is not None and persisted_row is not None:
        attr_model = persisted_model
        cv_metrics = dict(persisted_row.metrics or {})
        model_version = persisted_row.version_tag
    else:
        attr_model = AttributionModel(threshold=0.65)
        cv_metrics = attr_model.fit_synthetic_and_evaluate(pos_features)
        model_version = "synthetic-baseline"

    ctx.stats["attribution_cv"] = cv_metrics
    ctx.stats["attribution_model_version"] = model_version

    env_clf = EnvironmentClassifier()

    for a in assets:
        score, expl = attr_model.score_and_explain(feats_by_id[a.id])
        a.attribution_score = score
        a.attribution_expl = expl
        a.attribution_model_version = model_version

        fb = approved_fb_by_key.get(a.fqdn.lower())
        if fb is not None and fb.label in ("confirmed", "rejected"):
            a.is_shadow = False
        else:
            a.is_shadow = bool(score >= attr_model.threshold and not a.in_inventory)

        env, env_conf, env_ev = env_clf.classify(a.fqdn, a.http_meta or {}, a.cert_info or {}, llm=ctx.llm)
        a.env = env
        a.env_conf = env_conf
        crit, journeys = assign_criticality_and_journeys(a.fqdn, cj_cfg)
        a.criticality = crit
        a.journeys = journeys

        add_evidence(
            ctx.db,
            ctx.scan_id,
            "asset",
            a.id,
            "attribution_lr",
            "ml_attribution",
            {"score": score, "model_version": model_version, "top_features": expl},
            score,
        )
        add_evidence(
            ctx.db,
            ctx.scan_id,
            "asset",
            a.id,
            "env_classifier",
            env_ev["stage"],
            {"env": env, **env_ev},
            env_conf,
        )

        if env in ("UAT", "QA", "Development", "Testing", "Sandbox"):
            existing = ctx.db.query(Finding).filter(
                Finding.asset_id == a.id, Finding.kind == "exposed_nonprod"
            ).first()
            if existing is None:
                existing = Finding(
                    kind="exposed_nonprod", asset_id=a.id,
                    title=f"Exposed non-production ({env}) environment reachable externally: {a.fqdn}",
                    verdict="Applicable", confidence=env_conf, severity="High",
                    rationale=f"Asset classified as {env} via {env_ev['stage']} with signals {env_ev.get('signals', [])}.",
                    remediation_action=f"Restrict external ingress to {a.fqdn} behind VPN/Zero-Trust gateway",
                    first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                )
                ctx.db.add(existing)
                ctx.db.flush()
            else:
                existing.last_seen_scan = ctx.scan_id
                existing.status = "active"
            add_evidence(ctx.db, ctx.scan_id, "finding", existing.id, "env_classifier", env_ev["stage"], env_ev, env_conf)

        existing_sh = ctx.db.query(Finding).filter(
            Finding.asset_id == a.id, Finding.kind == "shadow_asset"
        ).first()
        if a.is_shadow:
            if existing_sh is None:
                existing_sh = Finding(
                    kind="shadow_asset", asset_id=a.id,
                    title=f"Shadow asset attributed to {ctx.guard.org} outside known inventory: {a.fqdn}",
                    verdict="Applicable", confidence=score, severity="High",
                    rationale=f"Attribution probability {score:.2f} ({model_version}) driven by {', '.join(e['feature'] for e in expl)}.",
                    remediation_action=f"Onboard {a.fqdn} into official CMDB/security inventory or decommission",
                    first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                )
                ctx.db.add(existing_sh)
                ctx.db.flush()
            else:
                existing_sh.last_seen_scan = ctx.scan_id
                existing_sh.status = "active"
            add_evidence(
                ctx.db, ctx.scan_id, "finding", existing_sh.id, "attribution_lr", "shadow_flag",
                {"score": score, "model_version": model_version, "top3": expl}, score,
            )
        elif existing_sh is not None and fb is not None and fb.label in ("confirmed", "rejected"):
            existing_sh.status = "gone"

    ctx.db.commit()
    return cv_metrics
