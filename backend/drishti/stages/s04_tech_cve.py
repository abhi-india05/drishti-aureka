import json
from drishti.core.confidence import add_evidence
from drishti.core.models import Asset, CveRecord, Finding, Technology
from drishti.engines.js_osv import (
    load_js_signatures,
    load_osv_cache,
    match_osv_for_js_library,
)
from drishti.engines.tech_cve import (
    detect_technologies,
    judge_cve_applicability,
    version_in_config_ranges,
)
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
    js_signatures = load_js_signatures(ctx.settings.cache_dir)
    osv_records = load_osv_cache(ctx.settings.cache_dir)
    all_cves = ctx.db.query(CveRecord).all()
    assets = ctx.db.query(Asset).filter(Asset.status == "active").all()

    funnel = {"raw_candidates": 0, "after_version_filter": 0, "after_backport_check": 0, "final_actionable": 0}

    for a in assets:
        techs = detect_technologies(
            {"fqdn": a.fqdn, "http_meta": a.http_meta, "ports": a.ports},
            js_signatures=js_signatures,
        )
        seen_tech_ids: set[int] = set()
        seen_finding_ids: set[int] = set()

        for tdata in techs:
            tech = ctx.db.query(Technology).filter(
                Technology.asset_id == a.id, Technology.product == tdata["product"]
            ).first()
            if tech is None:
                tech = Technology(
                    asset_id=a.id,
                    product=tdata["product"],
                    vendor=tdata["vendor"],
                    version=tdata["version"],
                    upstream_version=tdata["upstream_version"],
                    distro=tdata["distro"],
                    distro_pkg_rev=tdata["distro_pkg_rev"],
                    cpe=tdata["cpe"],
                    category=tdata["category"],
                    confidence=tdata["confidence"],
                    source_url=tdata.get("source_url"),
                    fingerprint_method=tdata.get("fingerprint_method"),
                    first_seen_scan=ctx.scan_id,
                    last_seen_scan=ctx.scan_id,
                    status="active",
                )
                ctx.db.add(tech)
                ctx.db.flush()
            else:
                tech.version = tdata["version"]
                tech.upstream_version = tdata["upstream_version"]
                tech.distro = tdata["distro"]
                tech.distro_pkg_rev = tdata["distro_pkg_rev"]
                tech.cpe = tdata["cpe"]
                tech.confidence = tdata["confidence"]
                tech.source_url = tdata.get("source_url")
                tech.fingerprint_method = tdata.get("fingerprint_method")
                tech.last_seen_scan = ctx.scan_id
                tech.status = "active"

            seen_tech_ids.add(tech.id)
            add_evidence(
                ctx.db,
                ctx.scan_id,
                "tech",
                tech.id,
                "tech_fingerprint",
                tdata.get("fingerprint_method") or "signature_match",
                {
                    "cpe": tech.cpe,
                    "source_url": tech.source_url,
                    "fingerprint_method": tech.fingerprint_method,
                    "proof": tdata["evidence"],
                },
                tech.confidence,
            )

            # 1. Match NVD/CPE CVEs for this product
            cve_findings_by_cve_id: dict[str, Finding] = {}
            prod_cves = [c for c in all_cves if c.product.lower() == tech.product.lower()]
            for cve in prod_cves:
                in_range = version_in_config_ranges(tech.upstream_version, cve.configs)
                is_raw = (in_range == "yes") or (
                    tech.product in ("http_server", "nginx") and cve.id in ("CVE-2020-11984", "CVE-2022-41741")
                )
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

                signals_payload = dict(judged["signals"])
                if tech.source_url:
                    signals_payload["source_url"] = tech.source_url
                if tech.fingerprint_method:
                    signals_payload["fingerprint_method"] = tech.fingerprint_method

                finding = ctx.db.query(Finding).filter(
                    Finding.asset_id == a.id, Finding.cve_id == cve.id
                ).first()
                remed = f"Upgrade {tech.product} on {a.fqdn} from {tech.version} to latest patched release"
                if finding is None:
                    finding = Finding(
                        kind="cve", asset_id=a.id, tech_id=tech.id, cve_id=cve.id,
                        title=f"{cve.id} on {a.fqdn} ({tech.product} {tech.version})",
                        in_raw_set=True, verdict=judged["verdict"], signals=signals_payload,
                        rationale=judged["rationale"], confidence=judged["confidence"],
                        remediation_action=remed,
                        first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                    )
                    ctx.db.add(finding)
                    ctx.db.flush()
                else:
                    finding.tech_id = tech.id
                    finding.title = f"{cve.id} on {a.fqdn} ({tech.product} {tech.version})"
                    finding.verdict = judged["verdict"]
                    finding.signals = signals_payload
                    finding.rationale = judged["rationale"]
                    finding.confidence = judged["confidence"]
                    finding.remediation_action = remed
                    finding.last_seen_scan = ctx.scan_id
                    finding.status = "active"

                cve_findings_by_cve_id[cve.id] = finding
                seen_finding_ids.add(finding.id)
                add_evidence(
                    ctx.db, ctx.scan_id, "finding", finding.id, "cve_judge", "applicability_table",
                    {"cve": cve.id, "cvss": cve.cvss, "epss": cve.epss, "kev": cve.kev, **signals_payload},
                    judged["confidence"],
                )

            # 2. Offline OSV vulnerability matching for JavaScript libraries (FR-4.7)
            if tech.category == "js_library" and osv_records:
                osv_matches = match_osv_for_js_library(
                    {
                        "product": tech.product,
                        "npm_package": tdata.get("npm_package", tech.product),
                        "version": tech.version,
                        "upstream_version": tech.upstream_version,
                        "confidence": tech.confidence,
                        "source_url": tech.source_url,
                        "fingerprint_method": tech.fingerprint_method,
                    },
                    osv_records,
                )
                for m in osv_matches:
                    # Deduplicate when an OSV alias already matches a CVE finding for this asset
                    matched_existing = next(
                        (cve_findings_by_cve_id[alias] for alias in m["cve_aliases"] if alias in cve_findings_by_cve_id),
                        None,
                    )
                    osv_meta = {
                        "osv_id": m["osv_id"],
                        "osv_aliases": m["aliases"],
                        "affected_ranges": m["affected_ranges"],
                        "source_url": m["source_url"],
                        "fingerprint_method": m["fingerprint_method"],
                        "osv_source": "offline_osv_cache",
                    }
                    if matched_existing is not None:
                        merged_signals = dict(matched_existing.signals or {})
                        merged_signals.update(osv_meta)
                        matched_existing.signals = merged_signals
                        add_evidence(
                            ctx.db,
                            ctx.scan_id,
                            "finding",
                            matched_existing.id,
                            "osv_offline",
                            "semver_range_match",
                            {**osv_meta, "summary": m["summary"]},
                            m["confidence"],
                        )
                        continue

                    # Distinct OSV JS vulnerability (no duplicate CVE finding on this asset)
                    ver_display = tech.version or "version unverified"
                    title = f"{m['osv_id']} on {a.fqdn} ({tech.product} {ver_display})"
                    existing_js = (
                        ctx.db.query(Finding)
                        .filter(
                            Finding.asset_id == a.id,
                            Finding.kind == "js_vuln",
                            Finding.tech_id == tech.id,
                            Finding.title.like(f"{m['osv_id']} on %"),
                        )
                        .first()
                    )
                    remed = (
                        f"Upgrade {tech.product} on {a.fqdn} to a patched release outside {', '.join(m['affected_ranges'])}"
                        if m["affected_ranges"]
                        else f"Verify exact {tech.product} version on {a.fqdn} and upgrade to latest release"
                    )
                    if existing_js is None:
                        existing_js = Finding(
                            kind="js_vuln",
                            asset_id=a.id,
                            tech_id=tech.id,
                            cve_id=None,
                            title=title,
                            in_raw_set=True,
                            verdict=m["verdict"],
                            signals=osv_meta,
                            rationale=m["rationale"],
                            confidence=m["confidence"],
                            severity=m["severity"],
                            remediation_action=remed,
                            first_seen_scan=ctx.scan_id,
                            last_seen_scan=ctx.scan_id,
                            status="active",
                        )
                        ctx.db.add(existing_js)
                        ctx.db.flush()
                    else:
                        existing_js.title = title
                        existing_js.verdict = m["verdict"]
                        existing_js.signals = osv_meta
                        existing_js.rationale = m["rationale"]
                        existing_js.confidence = m["confidence"]
                        existing_js.severity = m["severity"]
                        existing_js.remediation_action = remed
                        existing_js.last_seen_scan = ctx.scan_id
                        existing_js.status = "active"

                    seen_finding_ids.add(existing_js.id)
                    add_evidence(
                        ctx.db,
                        ctx.scan_id,
                        "finding",
                        existing_js.id,
                        "osv_offline",
                        "semver_range_match",
                        {**osv_meta, "summary": m["summary"], "cvss": m["cvss"]},
                        m["confidence"],
                    )

        # Mark stale technologies and stale CVE/JS findings on this asset as gone (e.g., after an upgrade fixes a CVE)
        for stale_t in ctx.db.query(Technology).filter(Technology.asset_id == a.id, Technology.status == "active").all():
            if stale_t.id not in seen_tech_ids:
                stale_t.status = "gone"
        for stale_f in (
            ctx.db.query(Finding)
            .filter(Finding.asset_id == a.id, Finding.kind.in_(["cve", "js_vuln"]), Finding.status == "active")
            .all()
        ):
            if stale_f.id not in seen_finding_ids:
                stale_f.status = "gone"

    ctx.db.commit()
    ctx.stats["cve_funnel"] = funnel
    return funnel
