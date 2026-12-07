import json
from drishti.core.confidence import add_evidence
from drishti.core.models import Asset, CveRecord, Finding, Technology
from drishti.engines.tech_cve import detect_technologies, judge_cve_applicability, version_in_config_ranges
from drishti.stages.context import ScanContext


def _seed_cves_if_needed(ctx: ScanContext):
    cves = json.loads((ctx.settings.cache_dir / "cve_seed.json").read_text(encoding="utf-8"))
    epss = json.loads((ctx.settings.cache_dir / "epss_seed.json").read_text(encoding="utf-8"))
    kevs = set(json.loads((ctx.settings.cache_dir / "kev_seed.json").read_text(encoding="utf-8")))
    for c in cves:
        ctx.db.merge(CveRecord(
            id=c["id"], vendor=c["vendor"], product=c["product"],
            description=c["description"], cvss=float(c["cvss"]), vector=c["vector"],
            epss=float(epss.get(c["id"], 0.05)), kev=(c["id"] in kevs), configs=c["configs"],
        ))
    ctx.db.commit()


def run(ctx: ScanContext) -> dict:
    _seed_cves_if_needed(ctx)
    tracker_data = json.loads((ctx.settings.cache_dir / "ubuntu_tracker_seed.json").read_text(encoding="utf-8"))
    all_cves = ctx.db.query(CveRecord).all()
    assets = ctx.db.query(Asset).filter(Asset.status == "active").all()

    funnel = {"raw_candidates": 0, "after_version_filter": 0, "after_backport_check": 0, "final_actionable": 0}

    for a in assets:
        techs = detect_technologies({
            "fqdn": a.fqdn, "http_meta": a.http_meta, "ports": a.ports,
        })
        for tdata in techs:
            tech = ctx.db.query(Technology).filter(
                Technology.asset_id == a.id, Technology.product == tdata["product"]
            ).first()
            if tech is None:
                tech = Technology(
                    asset_id=a.id, product=tdata["product"], vendor=tdata["vendor"],
                    version=tdata["version"], upstream_version=tdata["upstream_version"],
                    distro=tdata["distro"], distro_pkg_rev=tdata["distro_pkg_rev"],
                    cpe=tdata["cpe"], category=tdata["category"], confidence=tdata["confidence"],
                    first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                )
                ctx.db.add(tech)
                ctx.db.flush()
            else:
                tech.version = tdata["version"]
                tech.upstream_version = tdata["upstream_version"]
                tech.distro = tdata["distro"]
                tech.distro_pkg_rev = tdata["distro_pkg_rev"]
                tech.confidence = tdata["confidence"]
                tech.last_seen_scan = ctx.scan_id
                tech.status = "active"

            add_evidence(ctx.db, ctx.scan_id, "tech", tech.id, "tech_fingerprint", "signature_match", {"cpe": tech.cpe, "proof": tdata["evidence"]}, tech.confidence)

            # Match CVEs for this product
            prod_cves = [c for c in all_cves if c.product.lower() == tech.product.lower()]
            for cve in prod_cves:
                in_range = version_in_config_ranges(tech.upstream_version, cve.configs)
                # Raw baseline includes any CVE for the product whose upstream range matches (or broad naive CPE product match on demo products)
                is_raw = (in_range == "yes") or (tech.product in ("http_server", "nginx") and cve.id in ("CVE-2020-11984", "CVE-2022-41741"))
                if not is_raw:
                    continue

                funnel["raw_candidates"] += 1
                if in_range == "yes":
                    funnel["after_version_filter"] += 1

                judged = judge_cve_applicability(
                    {
                        "product": tech.product, "version": tech.version,
                        "upstream_version": tech.upstream_version,
                        "distro": tech.distro, "distro_pkg_rev": tech.distro_pkg_rev,
                        "confidence": tech.confidence,
                    },
                    {
                        "id": cve.id, "description": cve.description,
                        "cvss": cve.cvss, "vector": cve.vector, "kev": cve.kev, "configs": cve.configs,
                    },
                    tracker_data=tracker_data,
                    observed_modules=set(),
                    llm=ctx.llm,
                )

                if in_range == "yes" and judged["signals"]["backport_status"] != "fixed_in_distro":
                    funnel["after_backport_check"] += 1
                if judged["verdict"] in ("Applicable", "Likely"):
                    funnel["final_actionable"] += 1

                finding = ctx.db.query(Finding).filter(
                    Finding.asset_id == a.id, Finding.cve_id == cve.id
                ).first()
                remed = f"Upgrade {tech.product} on {a.fqdn} from {tech.version} to latest patched release"
                if finding is None:
                    finding = Finding(
                        kind="cve", asset_id=a.id, tech_id=tech.id, cve_id=cve.id,
                        title=f"{cve.id} on {a.fqdn} ({tech.product} {tech.version})",
                        in_raw_set=True, verdict=judged["verdict"], signals=judged["signals"],
                        rationale=judged["rationale"], confidence=judged["confidence"],
                        remediation_action=remed,
                        first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                    )
                    ctx.db.add(finding)
                    ctx.db.flush()
                else:
                    finding.verdict = judged["verdict"]
                    finding.signals = judged["signals"]
                    finding.rationale = judged["rationale"]
                    finding.confidence = judged["confidence"]
                    finding.last_seen_scan = ctx.scan_id
                    finding.status = "active"

                add_evidence(
                    ctx.db, ctx.scan_id, "finding", finding.id, "cve_judge", "applicability_table",
                    {"cve": cve.id, "cvss": cve.cvss, "epss": cve.epss, "kev": cve.kev, **judged["signals"]},
                    judged["confidence"],
                )

    ctx.db.commit()
    ctx.stats["cve_funnel"] = funnel
    return funnel
