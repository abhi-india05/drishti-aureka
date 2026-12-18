from drishti.core.confidence import add_evidence
from drishti.core.models import Asset, Dependency, Finding, ThirdParty
from drishti.engines.third_party import (
    compute_vendor_risk,
    extract_third_parties_for_asset,
    load_vendor_kb,
)
from drishti.stages.context import ScanContext

HYGIENE_KINDS = ("missing_sri", "dangling_cname", "permissive_spf", "cert_expiring")


def run(ctx: ScanContext) -> int:
    kb = load_vendor_kb(ctx.settings.cache_dir)
    assets = ctx.db.query(Asset).filter(Asset.status == "active").all()
    dep_count = 0

    for a in assets:
        deps, hygiene = extract_third_parties_for_asset(
            {"fqdn": a.fqdn, "ip": a.ip, "http_meta": a.http_meta, "dns_records": a.dns_records, "cert_info": a.cert_info},
            kb,
        )
        seen_dep_ids: set[int] = set()
        seen_hyg_ids: set[int] = set()

        for d in deps:
            vinfo = d["vendor"]
            tp = ctx.db.query(ThirdParty).filter(ThirdParty.name == vinfo["name"]).first()
            if tp is None:
                tp = ThirdParty(
                    name=vinfo["name"],
                    domain_pattern=vinfo["patterns"][0],
                    category=vinfo["category"],
                    sensitivity=vinfo["sensitivity"],
                    criticality=vinfo["criticality"],
                )
                ctx.db.add(tp)
                ctx.db.flush()

            dep = ctx.db.query(Dependency).filter(
                Dependency.asset_id == a.id, Dependency.third_party_id == tp.id, Dependency.kind == d["kind"]
            ).first()
            if dep is None:
                dep = Dependency(
                    asset_id=a.id, third_party_id=tp.id, kind=d["kind"], detail=d["detail"],
                    has_sri=d["has_sri"], confidence=d["confidence"],
                    first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                )
                ctx.db.add(dep)
                ctx.db.flush()
            else:
                dep.detail = d["detail"]
                dep.has_sri = d["has_sri"]
                dep.last_seen_scan = ctx.scan_id
                dep.status = "active"
            seen_dep_ids.add(dep.id)
            add_evidence(ctx.db, ctx.scan_id, "dep", dep.id, "third_party_extractor", d["kind"], d["evidence"], d["confidence"])
            dep_count += 1

        for h in hygiene:
            f = ctx.db.query(Finding).filter(
                Finding.asset_id == a.id, Finding.kind == h["kind"], Finding.title == h["title"]
            ).first()
            if f is None:
                f = Finding(
                    kind=h["kind"], asset_id=a.id, title=h["title"], verdict="Applicable",
                    confidence=h["confidence"], severity=h["severity"],
                    rationale=h["title"], remediation_action=h["remediation_action"],
                    first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                )
                ctx.db.add(f)
                ctx.db.flush()
            else:
                f.last_seen_scan = ctx.scan_id
                f.status = "active"
            seen_hyg_ids.add(f.id)
            add_evidence(ctx.db, ctx.scan_id, "finding", f.id, "hygiene_check", h["kind"], h["evidence"], h["confidence"])

        # Mark removed dependencies and resolved hygiene findings as 'gone' so monitoring diffs & remediation verification work cleanly
        for stale_d in ctx.db.query(Dependency).filter(Dependency.asset_id == a.id, Dependency.status == "active").all():
            if stale_d.id not in seen_dep_ids:
                stale_d.status = "gone"
        for stale_h in ctx.db.query(Finding).filter(Finding.asset_id == a.id, Finding.kind.in_(HYGIENE_KINDS), Finding.status == "active").all():
            if stale_h.id not in seen_hyg_ids:
                stale_h.status = "gone"

    # Score every ThirdParty vendor
    all_tps = ctx.db.query(ThirdParty).all()
    all_deps = ctx.db.query(Dependency).filter(Dependency.status == "active").all()
    asset_map = {a.id: a for a in assets}

    for tp in all_tps:
        tp_deps = [d for d in all_deps if d.third_party_id == tp.id]
        aff = [{"criticality": asset_map[d.asset_id].criticality} for d in tp_deps if d.asset_id in asset_map]
        missing_sri = any(d.kind == "script" and d.has_sri is False for d in tp_deps)
        hyg_gap = any(d.kind == "cname" and not (asset_map.get(d.asset_id) and asset_map[d.asset_id].ip) for d in tp_deps)
        tp.risk_score = compute_vendor_risk(
            {"sensitivity": tp.sensitivity}, aff, len(assets), missing_sri, hyg_gap
        )

    ctx.db.commit()
    return dep_count
