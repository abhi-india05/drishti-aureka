from drishti.core.models import (
    ApiEndpoint, Asset, AttackPath, CveRecord, Dependency, Finding, ThirdParty,
)
from drishti.engines.compliance import (
    get_compliance_tags_for_kind,
    load_compliance_config,
)
from drishti.engines.graph_risk import (
    compute_risk_score,
    generate_attack_paths,
    load_yaml_safe,
)
from drishti.stages.context import ScanContext


def run(ctx: ScanContext) -> dict:
    cj_cfg = load_yaml_safe(ctx.settings.cache_dir / "criticality_journeys.yaml")
    comp_cfg = load_compliance_config(ctx.settings.cache_dir)
    j_imp = cj_cfg.get("journey_importance", {})

    assets = ctx.db.query(Asset).filter(Asset.status == "active").all()
    asset_map = {a.id: a for a in assets}
    cve_map = {c.id: c for c in ctx.db.query(CveRecord).all()}
    findings = ctx.db.query(Finding).filter(Finding.status == "active").all()

    total_risk = 0.0
    for f in findings:
        a = asset_map.get(f.asset_id)
        if not a:
            continue
        cve = cve_map.get(f.cve_id) if f.cve_id else None
        reach = (f.signals or {}).get("reachability", "network")
        risk, band, breakdown = compute_risk_score(
            kind=f.kind,
            cvss=cve.cvss if cve else None,
            epss=cve.epss if cve else None,
            kev=bool(cve.kev) if cve else False,
            env=a.env,
            criticality=a.criticality,
            journeys=a.journeys or [],
            journey_imp_map=j_imp,
            confidence=f.confidence,
            cdn_waf=(a.infra_info or {}).get("cdn_waf", "none"),
            severity_hint=f.severity,
            reachability=reach,
        )
        # Non-applicable / unlikely CVEs carry zero actionable risk
        if f.verdict not in ("Applicable", "Likely"):
            risk = 0.0
            band = "Suppressed"

        f.risk_score = risk
        f.severity = band
        f.risk_breakdown = breakdown
        # Regulatory theme tags are thematic metadata only and never modify risk_score
        f.compliance_tags = get_compliance_tags_for_kind(f.kind, comp_cfg)
        total_risk += risk

    # Generate supply-chain & exposure attack paths (AP-1 .. AP-6)
    ctx.db.query(AttackPath).filter(AttackPath.scan_id == ctx.scan_id).delete()
    apis = ctx.db.query(ApiEndpoint).filter(ApiEndpoint.status == "active").all()
    tps = ctx.db.query(ThirdParty).all()
    deps = ctx.db.query(Dependency).filter(Dependency.status == "active").all()

    paths = generate_attack_paths(assets, findings, apis, tps, deps, llm=ctx.llm)
    for p in paths:
        ctx.db.add(AttackPath(
            scan_id=ctx.scan_id, pattern=p["pattern"], title=p["title"],
            nodes=p["nodes"], likelihood=p["likelihood"], impact=p["impact"],
            score=p["score"], narrative=p["narrative"],
        ))

    ctx.db.commit()
    summary = {"total_risk": round(total_risk, 1), "attack_paths": len(paths)}
    ctx.stats.update(summary)
    return summary
