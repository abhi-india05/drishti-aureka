import ipaddress
from drishti.core.confidence import add_evidence
from drishti.core.models import Asset, Finding
from drishti.engines.attribution import (
    AttributionModel,
    compute_tfidf_similarities,
    extract_attribution_features,
)
from drishti.engines.env_cls import EnvironmentClassifier
from drishti.engines.graph_risk import assign_criticality_and_journeys, load_yaml_safe
from drishti.stages.context import ScanContext


def run(ctx: ScanContext) -> dict:
    assets = ctx.db.query(Asset).filter(Asset.status == "active").all()
    if not assets:
        return {}

    cj_cfg = load_yaml_safe(ctx.settings.cache_dir / "criticality_journeys.yaml")
    asset_dicts = [
        {
            "id": a.id, "fqdn": a.fqdn, "ip": a.ip, "cert_info": a.cert_info,
            "http_meta": a.http_meta, "in_inventory": a.in_inventory,
        }
        for a in assets
    ]
    known_assets = [a for a in asset_dicts if a["in_inventory"]]
    known_fqdns = {a["fqdn"] for a in known_assets}
    known_subnets = set()
    known_analytics = set()
    known_links = set()
    known_sans = set()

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
    feats_by_id = {}
    pos_features = []
    for a in asset_dicts:
        fvec = extract_attribution_features(
            a, ctx.guard.org, ctx.guard.domains,
            known_subnets, known_analytics, known_links, known_sans,
            centroid_sim=sims.get(a["fqdn"], 0.0),
        )
        feats_by_id[a["id"]] = fvec
        if a["in_inventory"]:
            pos_features.append(fvec)

    attr_model = AttributionModel(threshold=0.65)
    cv_metrics = attr_model.fit_synthetic_and_evaluate(pos_features)
    ctx.stats["attribution_cv"] = cv_metrics

    env_clf = EnvironmentClassifier()

    for a in assets:
        score, expl = attr_model.score_and_explain(feats_by_id[a.id])
        a.attribution_score = score
        a.attribution_expl = expl
        a.is_shadow = bool(score >= attr_model.threshold and not a.in_inventory)

        env, env_conf, env_ev = env_clf.classify(a.fqdn, a.http_meta or {}, a.cert_info or {}, llm=ctx.llm)
        a.env = env
        a.env_conf = env_conf
        crit, journeys = assign_criticality_and_journeys(a.fqdn, cj_cfg)
        a.criticality = crit
        a.journeys = journeys

        add_evidence(ctx.db, ctx.scan_id, "asset", a.id, "attribution_lr", "ml_attribution", {"score": score, "top_features": expl}, score)
        add_evidence(ctx.db, ctx.scan_id, "asset", a.id, "env_classifier", env_ev["stage"], {"env": env, **env_ev}, env_conf)

        # Raise finding for exposed non-production environments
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

        # Raise finding for shadow assets
        if a.is_shadow:
            existing_sh = ctx.db.query(Finding).filter(
                Finding.asset_id == a.id, Finding.kind == "shadow_asset"
            ).first()
            if existing_sh is None:
                existing_sh = Finding(
                    kind="shadow_asset", asset_id=a.id,
                    title=f"Shadow asset attributed to {ctx.guard.org} outside known inventory: {a.fqdn}",
                    verdict="Applicable", confidence=score, severity="High",
                    rationale=f"Attribution probability {score:.2f} driven by {', '.join(e['feature'] for e in expl)}.",
                    remediation_action=f"Onboard {a.fqdn} into official CMDB/security inventory or decommission",
                    first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                )
                ctx.db.add(existing_sh)
                ctx.db.flush()
            else:
                existing_sh.last_seen_scan = ctx.scan_id
                existing_sh.status = "active"
            add_evidence(ctx.db, ctx.scan_id, "finding", existing_sh.id, "attribution_lr", "shadow_flag", {"score": score, "top3": expl}, score)

    ctx.db.commit()
    return cv_metrics
