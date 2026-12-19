"""Threat Intelligence Correlation, Analyst Disposition & Alerting Service (v1.2 WP4-WP7).

Core Governance & Evidence Rules:
* Only correlates supported by explicit data relationships (exact IP, exact/normalized domain,
  canonical URL, KEV CVE, third-party vendor domain, explicit technology product tag).
* Never labels an asset compromised solely from an IOC match — uses cautious investigation wording.
* Preserves analyst disposition across re-correlations; rejecting a match never deletes the IOC.
* Deduplicates alerts via stable match identity (``ti_match:{match_key}``) using existing
  Notification infrastructure (honest local-only delivery; never fakes external delivery).
"""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlsplit
from fastapi import HTTPException
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.config import Settings
from drishti.core.models import (
    ApiEndpoint,
    Asset,
    Dependency,
    Finding,
    KevEntry,
    SbomComponent,
    Scan,
    Technology,
    ThirdParty,
    ThreatFeedRun,
    ThreatFeedSource,
    ThreatIndicator,
    ThreatMatch,
    ThreatMatchReview,
)
from drishti.engines.threat_intel_ioc import canonicalize_url, defang_indicator, IocValidationError
from drishti.engines.threat_intel_scoring import compute_freshness_status, evaluate_match_scores
from drishti.services.notification_service import create_notification_dedup
from drishti.services.threat_intel_ingestion import (
    ensure_default_feed_sources,
    expire_stale_indicators,
    serialize_feed_run,
    serialize_feed_source,
)

ALLOWED_DISPOSITIONS = frozenset({"confirmed", "rejected", "inconclusive", "needs_investigation"})


def _normalize_url_host_and_path(url: str) -> tuple[str, str]:
    try:
        canon = canonicalize_url(url)
    except IocValidationError:
        return "", ""
    p = urlsplit(canon)
    return (p.hostname or "").lower(), (p.path or "/").rstrip("/") or "/"


def _upsert_match(
    db: Session,
    *,
    match_key: str,
    match_category: str,
    source_name: str,
    is_synthetic_fixture: bool,
    supporting_observation: dict,
    explanation: str,
    scores: dict,
    freshness_status: str,
    indicator_id: int | None = None,
    kev_cve_id: str | None = None,
    asset_id: int | None = None,
    finding_id: int | None = None,
    third_party_id: int | None = None,
    technology_id: int | None = None,
    scan_id: int | None = None,
    alert_severity: str = "High",
    alert_entity_key: str = "",
    now: datetime,
) -> tuple[ThreatMatch, bool]:
    existing = db.query(ThreatMatch).filter_by(match_key=match_key).first()
    created = existing is None
    if existing is None:
        row = ThreatMatch(
            match_key=match_key,
            indicator_id=indicator_id,
            kev_cve_id=kev_cve_id,
            asset_id=asset_id,
            finding_id=finding_id,
            third_party_id=third_party_id,
            technology_id=technology_id,
            scan_id=scan_id,
            match_category=match_category,
            source_name=source_name,
            is_synthetic_fixture=is_synthetic_fixture,
            supporting_observation=supporting_observation,
            explanation=explanation,
            source_confidence=scores["source_confidence"],
            match_quality_score=scores["match_quality_score"],
            business_relevance_score=scores["business_relevance_score"],
            relevance_factors=scores["relevance_factors"],
            freshness_status=freshness_status,
            status="expired" if freshness_status == "expired" else "active",
            disposition="unreviewed",
            first_matched_at=now,
            last_matched_at=now,
        )
        db.add(row)
        db.flush()
    else:
        row = existing
        row.scan_id = scan_id or row.scan_id
        row.supporting_observation = supporting_observation
        row.explanation = explanation
        row.source_confidence = scores["source_confidence"]
        row.match_quality_score = scores["match_quality_score"]
        row.business_relevance_score = scores["business_relevance_score"]
        row.relevance_factors = scores["relevance_factors"]
        row.freshness_status = freshness_status
        row.status = "expired" if freshness_status == "expired" else "active"
        row.last_matched_at = now
        # NEVER silently overwrite existing analyst disposition!

    # Emit one idempotent alert per active/unrejected match (deduped by stable match_key)
    if row.status == "active" and row.disposition != "rejected" and scores["business_relevance_score"] >= 50.0:
        fixture_tag = " [Synthetic Fixture]" if is_synthetic_fixture else ""
        create_notification_dedup(
            db,
            dedup_key=f"ti_match:{match_key}",
            entity_type="threat_intel",
            entity_key=alert_entity_key or match_key,
            severity=alert_severity,
            title=f"[Threat Intel{fixture_tag}] {match_category.replace('_', ' ').title()}: {alert_entity_key or match_key}",
            summary=explanation[:380],
            scan_id=scan_id,
            channel="in_app",
            commit=False,
        )
    return row, created


def correlate_threat_intelligence(
    db: Session,
    *,
    settings: Settings,
    scan_id: int | None = None,
) -> dict:
    """Deterministically correlates active ThreatIndicators & KevEntries against observed Drishti entities."""
    now = datetime.now(timezone.utc)
    expire_stale_indicators(db, now=now)

    if scan_id is None:
        latest = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).first()
        scan_id = latest.id if latest else None

    assets = db.query(Asset).filter(Asset.status == "active").all()
    findings = db.query(Finding).filter(Finding.status == "active").all()
    techs = db.query(Technology).filter(Technology.status == "active").all()
    apis = db.query(ApiEndpoint).filter(ApiEndpoint.status == "active").all()
    tps = db.query(ThirdParty).all()
    deps = db.query(Dependency).filter(Dependency.status == "active").all()
    asset_by_id = {a.id: a for a in assets}

    active_indicators = db.query(ThreatIndicator).filter(ThreatIndicator.status == "active").all()
    kev_entries = db.query(KevEntry).all()
    kev_by_cve = {k.cve_id.upper(): k for k in kev_entries}

    created_count = 0
    updated_count = 0

    # 1. IOC Correlations
    for ind in active_indicators:
        fresh = compute_freshness_status(
            observed_at=ind.last_seen or ind.ingested_at,
            expires_at=ind.expires_at,
            stale_hours=settings.threat_intel_stale_hours,
            now=now,
        )
        safe_disp = defang_indicator(ind.indicator_type, ind.normalized_value)
        ind_sev = ind.severity or "Medium"

        # 1a. Exact IPv4 / IPv6 match against Asset.ip
        if ind.indicator_type in ("ipv4", "ipv6"):
            for a in assets:
                if a.ip and a.ip.strip().lower() == ind.normalized_value.lower():
                    scores = evaluate_match_scores(
                        match_category="exact_ip_match",
                        source_name=ind.source_name,
                        source_confidence=ind.source_confidence,
                        freshness_status=fresh,
                        asset_criticality=a.criticality,
                        asset_env=a.env,
                        asset_is_shadow=bool(a.is_shadow),
                        finding_severity=ind_sev,
                    )
                    mkey = f"ind:{ind.id}:asset:{a.id}:exact_ip_match"
                    _, is_new = _upsert_match(
                        db,
                        match_key=mkey,
                        match_category="exact_ip_match",
                        source_name=ind.source_name,
                        is_synthetic_fixture=bool(ind.is_synthetic_fixture),
                        supporting_observation={"asset_fqdn": a.fqdn, "observed_ip": a.ip, "indicator_defanged": safe_disp, "threat_category": ind.threat_category},
                        explanation=(
                            f"Potential threat association requiring investigation: observed asset {a.fqdn} "
                            f"resolves to IP {safe_disp}, matching {ind.source_name} indicator ({ind.threat_category})."
                        ),
                        scores=scores,
                        freshness_status=fresh,
                        indicator_id=ind.id,
                        asset_id=a.id,
                        scan_id=scan_id,
                        alert_severity=ind_sev,
                        alert_entity_key=a.fqdn,
                        now=now,
                    )
                    created_count += int(is_new)
                    updated_count += int(not is_new)

        # 1b. Exact / normalized domain match against Asset.fqdn, DNS CNAME targets, and ThirdParty vendors
        elif ind.indicator_type == "domain":
            for a in assets:
                fqdn_low = (a.fqdn or "").strip().lower().rstrip(".")
                if fqdn_low == ind.normalized_value:
                    cat = "exact_domain_match" if (ind.original_value.strip().lower() == fqdn_low) else "normalized_domain_match"
                    scores = evaluate_match_scores(
                        match_category=cat,
                        source_name=ind.source_name,
                        source_confidence=ind.source_confidence,
                        freshness_status=fresh,
                        asset_criticality=a.criticality,
                        asset_env=a.env,
                        asset_is_shadow=bool(a.is_shadow),
                        finding_severity=ind_sev,
                    )
                    mkey = f"ind:{ind.id}:asset:{a.id}:{cat}"
                    _, is_new = _upsert_match(
                        db,
                        match_key=mkey,
                        match_category=cat,
                        source_name=ind.source_name,
                        is_synthetic_fixture=bool(ind.is_synthetic_fixture),
                        supporting_observation={"asset_fqdn": a.fqdn, "indicator_defanged": safe_disp, "original_value": ind.original_value, "threat_category": ind.threat_category},
                        explanation=(
                            f"Intelligence match requiring investigation: observed external domain {a.fqdn} "
                            f"matches {ind.source_name} domain indicator {safe_disp} ({ind.threat_category})."
                        ),
                        scores=scores,
                        freshness_status=fresh,
                        indicator_id=ind.id,
                        asset_id=a.id,
                        scan_id=scan_id,
                        alert_severity=ind_sev,
                        alert_entity_key=a.fqdn,
                        now=now,
                    )
                    created_count += int(is_new)
                    updated_count += int(not is_new)

            # Vendor-associated threat context (exact domain match against ThirdParty.domain_pattern or active Dependency detail host)
            for tp in tps:
                pat = (tp.domain_pattern or "").strip().lower().rstrip(".")
                tp_deps = [d for d in deps if d.third_party_id == tp.id]
                dep_hosts = {
                    (urlsplit(d.detail).hostname or d.detail).strip().lower().rstrip(".")
                    for d in tp_deps
                    if d.detail
                }
                if ind.normalized_value == pat or ind.normalized_value in dep_hosts:
                    aff_assets = [asset_by_id[d.asset_id] for d in tp_deps if d.asset_id in asset_by_id]
                    max_crit = max((a.criticality for a in aff_assets), default=tp.criticality)
                    scores = evaluate_match_scores(
                        match_category="vendor_associated_context",
                        source_name=ind.source_name,
                        source_confidence=ind.source_confidence,
                        freshness_status=fresh,
                        asset_criticality=max_crit,
                        asset_env="Production" if any(a.env == "Production" for a in aff_assets) else "Unknown",
                        finding_severity=ind_sev,
                        vendor_criticality=tp.criticality,
                    )
                    mkey = f"ind:{ind.id}:vendor:{tp.id}:vendor_associated_context"
                    _, is_new = _upsert_match(
                        db,
                        match_key=mkey,
                        match_category="vendor_associated_context",
                        source_name=ind.source_name,
                        is_synthetic_fixture=bool(ind.is_synthetic_fixture),
                        supporting_observation={
                            "vendor_name": tp.name,
                            "vendor_pattern": tp.domain_pattern,
                            "affected_assets": sorted({a.fqdn for a in aff_assets}),
                            "indicator_defanged": safe_disp,
                            "threat_category": ind.threat_category,
                        },
                        explanation=(
                            f"Vendor-associated threat context: third-party vendor {tp.name} ({tp.domain_pattern}) "
                            f"matches {ind.source_name} indicator {safe_disp} ({ind.threat_category}), impacting "
                            f"{len(aff_assets)} observed asset(s)."
                        ),
                        scores=scores,
                        freshness_status=fresh,
                        indicator_id=ind.id,
                        third_party_id=tp.id,
                        asset_id=aff_assets[0].id if aff_assets else None,
                        scan_id=scan_id,
                        alert_severity=ind_sev,
                        alert_entity_key=tp.name,
                        now=now,
                    )
                    created_count += int(is_new)
                    updated_count += int(not is_new)

        # 1c. Canonical URL match against observed Asset host + observed API/HTTP paths
        elif ind.indicator_type == "url":
            ind_host, ind_path = _normalize_url_host_and_path(ind.normalized_value)
            for a in assets:
                if (a.fqdn or "").strip().lower().rstrip(".") != ind_host:
                    continue
                http_meta = a.http_meta or {}
                observed_paths = {"/"}
                if http_meta.get("admin_exposed"):
                    observed_paths.add("/admin")
                for opath in (http_meta.get("observed_paths") or []):
                    if isinstance(opath, str) and opath.startswith("/"):
                        observed_paths.add(opath.rstrip("/") or "/")
                for lnk in (http_meta.get("links") or []):
                    if isinstance(lnk, str):
                        lhost, lpath = _normalize_url_host_and_path(lnk)
                        if lhost == ind_host and lpath:
                            observed_paths.add(lpath)
                for f_item in findings:
                    if f_item.asset_id == a.id and "/admin" in (f_item.title or "").lower():
                        observed_paths.add("/admin")
                for ap in apis:
                    if ap.asset_id == a.id:
                        _, ap_path = _normalize_url_host_and_path(ap.base_url or "")
                        if ap_path:
                            observed_paths.add(ap_path)
                        for ep in (ap.endpoints or []):
                            if isinstance(ep, str) and ep.startswith("/"):
                                observed_paths.add(ep.rstrip("/") or "/")
                if ind_path in observed_paths or ind_path == "/":
                    scores = evaluate_match_scores(
                        match_category="exact_url_match",
                        source_name=ind.source_name,
                        source_confidence=ind.source_confidence,
                        freshness_status=fresh,
                        asset_criticality=a.criticality,
                        asset_env=a.env,
                        asset_is_shadow=bool(a.is_shadow),
                        finding_severity=ind_sev,
                    )
                    mkey = f"ind:{ind.id}:asset:{a.id}:exact_url_match"
                    _, is_new = _upsert_match(
                        db,
                        match_key=mkey,
                        match_category="exact_url_match",
                        source_name=ind.source_name,
                        is_synthetic_fixture=bool(ind.is_synthetic_fixture),
                        supporting_observation={"asset_fqdn": a.fqdn, "matched_path": ind_path, "indicator_defanged": safe_disp, "threat_category": ind.threat_category},
                        explanation=(
                            f"Potential threat association requiring investigation: observed path '{ind_path}' on {a.fqdn} "
                            f"matches canonical URL indicator {safe_disp} from {ind.source_name}."
                        ),
                        scores=scores,
                        freshness_status=fresh,
                        indicator_id=ind.id,
                        asset_id=a.id,
                        scan_id=scan_id,
                        alert_severity=ind_sev,
                        alert_entity_key=a.fqdn,
                        now=now,
                    )
                    created_count += int(is_new)
                    updated_count += int(not is_new)

        # 1c-bis. Exact SHA-256 hash match against observed SBOM / software component hashes
        elif ind.indicator_type == "sha256":
            sbom_comps = db.query(SbomComponent).filter(SbomComponent.sha256 == ind.normalized_value.lower()).all()
            for sc in sbom_comps:
                a = asset_by_id.get(sc.asset_id) if sc.asset_id else None
                scores = evaluate_match_scores(
                    match_category="exact_hash_match", source_name=ind.source_name,
                    source_confidence=ind.source_confidence, freshness_status=fresh,
                    asset_criticality=a.criticality if a else 4, asset_env=a.env if a else "Unknown", finding_severity=ind_sev,
                )
                mkey = f"ind:{ind.id}:sbom_comp:{sc.id}:exact_hash_match"
                _, is_new = _upsert_match(
                    db, match_key=mkey, match_category="exact_hash_match", source_name=ind.source_name,
                    is_synthetic_fixture=bool(ind.is_synthetic_fixture),
                    supporting_observation={"component_name": sc.name, "component_version": sc.version, "purl": sc.purl, "sha256": sc.sha256, "asset_fqdn": a.fqdn if a else "", "threat_category": ind.threat_category},
                    explanation=f"Potential threat association requiring investigation: software component {sc.name}@{sc.version} on {a.fqdn if a else 'ingested SBOM'} matches SHA-256 indicator {safe_disp[:16]}... from {ind.source_name} ({ind.threat_category}).",
                    scores=scores, freshness_status=fresh, indicator_id=ind.id, asset_id=sc.asset_id, third_party_id=sc.third_party_id, scan_id=scan_id, alert_severity=ind_sev, alert_entity_key=f"{sc.name}@{sc.version}", now=now,
                )
                created_count += int(is_new)
                updated_count += int(not is_new)

        # 1d. Explicit Technology-associated threat context (only when metadata explicitly declares related_product)
        rel_prod = str((ind.raw_metadata or {}).get("related_product") or "").strip().lower()
        if rel_prod:
            for t in techs:
                if (t.product or "").strip().lower() == rel_prod and t.asset_id in asset_by_id:
                    a = asset_by_id[t.asset_id]
                    scores = evaluate_match_scores(
                        match_category="technology_associated_context",
                        source_name=ind.source_name,
                        source_confidence=ind.source_confidence,
                        freshness_status=fresh,
                        asset_criticality=a.criticality,
                        asset_env=a.env,
                        asset_is_shadow=bool(a.is_shadow),
                        finding_severity=ind_sev,
                    )
                    mkey = f"ind:{ind.id}:tech:{t.id}:technology_associated_context"
                    _, is_new = _upsert_match(
                        db,
                        match_key=mkey,
                        match_category="technology_associated_context",
                        source_name=ind.source_name,
                        is_synthetic_fixture=bool(ind.is_synthetic_fixture),
                        supporting_observation={
                            "asset_fqdn": a.fqdn,
                            "product": t.product,
                            "version": t.version,
                            "indicator_defanged": safe_disp,
                            "related_product": rel_prod,
                        },
                        explanation=(
                            f"Threat context relevant to observed technology: {t.product} {t.version} on {a.fqdn} "
                            f"is explicitly associated with {ind.source_name} indicator {safe_disp} ({ind.threat_category})."
                        ),
                        scores=scores,
                        freshness_status=fresh,
                        indicator_id=ind.id,
                        asset_id=a.id,
                        technology_id=t.id,
                        scan_id=scan_id,
                        alert_severity=ind_sev,
                        alert_entity_key=f"{a.fqdn}:{t.product}",
                        now=now,
                    )
                    created_count += int(is_new)
                    updated_count += int(not is_new)

    # 2. CISA KEV Correlations against observed Vulnerability Findings
    for f in findings:
        if not f.cve_id:
            continue
        kev = kev_by_cve.get(f.cve_id.strip().upper())
        if kev is None:
            continue
        a = asset_by_id.get(f.asset_id)
        fresh = compute_freshness_status(
            observed_at=kev.source_updated_at or kev.ingested_at,
            expires_at=None,
            stale_hours=settings.threat_intel_stale_hours,
            now=now,
        )
        ransom_known = (kev.known_ransomware_use or "").strip().lower() == "known"
        scores = evaluate_match_scores(
            match_category="cve_kev_match",
            source_name=kev.source_name,
            source_confidence=100 if not kev.is_synthetic_fixture else 95,
            freshness_status=fresh,
            asset_criticality=a.criticality if a else 3,
            asset_env=a.env if a else "Unknown",
            asset_is_shadow=bool(a.is_shadow) if a else False,
            finding_severity=f.severity,
            is_kev_listed=True,
            known_ransomware_use=ransom_known,
        )
        mkey = f"kev:{kev.cve_id}:finding:{f.id}:cve_kev_match"
        asset_label = a.fqdn if a else f"asset:{f.asset_id}"
        _, is_new = _upsert_match(
            db,
            match_key=mkey,
            match_category="cve_kev_match",
            source_name=kev.source_name,
            is_synthetic_fixture=bool(kev.is_synthetic_fixture),
            supporting_observation={
                "cve_id": kev.cve_id,
                "finding_id": f.id,
                "finding_verdict": f.verdict,
                "asset_fqdn": asset_label,
                "date_added": kev.date_added,
                "due_date": kev.due_date,
                "known_ransomware_use": kev.known_ransomware_use,
                "required_action": kev.required_action,
            },
            explanation=(
                f"Vulnerability listed in CISA KEV ({kev.cve_id} — {kev.vulnerability_name}) matches finding #{f.id} "
                f"on {asset_label} (Drishti verdict: {f.verdict}). Listing indicates known external exploitation; "
                f"verify applicability in local environment."
            ),
            scores=scores,
            freshness_status=fresh,
            kev_cve_id=kev.cve_id,
            asset_id=f.asset_id,
            finding_id=f.id,
            scan_id=scan_id,
            alert_severity="Critical" if f.verdict in ("Applicable", "Likely") else "Medium",
            alert_entity_key=f"{kev.cve_id}@{asset_label}",
            now=now,
        )
        created_count += int(is_new)
        updated_count += int(not is_new)

    db.commit()
    return {
        "scan_id": scan_id,
        "indicators_evaluated": len(active_indicators),
        "kev_entries_evaluated": len(kev_entries),
        "matches_created": created_count,
        "matches_updated": updated_count,
        "total_active_matches": db.query(ThreatMatch).filter(ThreatMatch.status == "active").count(),
    }


def serialize_indicator(ind: ThreatIndicator, *, stale_hours: int = 48, linked_match_count: int = 0) -> dict:
    fresh = compute_freshness_status(
        observed_at=ind.last_seen or ind.ingested_at,
        expires_at=ind.expires_at,
        stale_hours=stale_hours,
    )
    return {
        "id": ind.id,
        "indicator_type": ind.indicator_type,
        "normalized_value": ind.normalized_value,
        "defanged_value": defang_indicator(ind.indicator_type, ind.normalized_value),
        "original_value": ind.original_value,
        "source_name": ind.source_name,
        "source_record_id": ind.source_record_id,
        "is_synthetic_fixture": bool(ind.is_synthetic_fixture),
        "threat_category": ind.threat_category,
        "threat_tags": list(ind.threat_tags or []),
        "first_seen": ind.first_seen.isoformat() if ind.first_seen else None,
        "last_seen": ind.last_seen.isoformat() if ind.last_seen else None,
        "source_published_at": ind.source_published_at.isoformat() if ind.source_published_at else None,
        "ingested_at": ind.ingested_at.isoformat() if ind.ingested_at else None,
        "expires_at": ind.expires_at.isoformat() if ind.expires_at else None,
        "source_confidence": ind.source_confidence,
        "source_confidence_available": ind.source_confidence is not None,
        "severity": ind.severity,
        "source_reference": ind.source_reference,
        "raw_metadata": ind.raw_metadata or {},
        "status": ind.status,
        "freshness_status": fresh,
        "linked_match_count": linked_match_count,
    }


def serialize_threat_match(
    m: ThreatMatch,
    *,
    indicator: ThreatIndicator | None = None,
    kev: KevEntry | None = None,
    asset: Asset | None = None,
    finding: Finding | None = None,
    vendor: ThirdParty | None = None,
    reviews: list[ThreatMatchReview] | None = None,
) -> dict:
    return {
        "id": m.id,
        "match_key": m.match_key,
        "match_category": m.match_category,
        "source_name": m.source_name,
        "is_synthetic_fixture": bool(m.is_synthetic_fixture),
        "indicator": (
            {
                "id": indicator.id,
                "indicator_type": indicator.indicator_type,
                "defanged_value": defang_indicator(indicator.indicator_type, indicator.normalized_value),
                "threat_category": indicator.threat_category,
                "status": indicator.status,
            }
            if indicator
            else None
        ),
        "kev": (
            {
                "cve_id": kev.cve_id,
                "vendor": kev.vendor,
                "product": kev.product,
                "vulnerability_name": kev.vulnerability_name,
                "date_added": kev.date_added,
                "due_date": kev.due_date,
                "known_ransomware_use": kev.known_ransomware_use,
                "required_action": kev.required_action,
            }
            if kev
            else None
        ),
        "asset": {"id": asset.id, "fqdn": asset.fqdn, "env": asset.env, "criticality": asset.criticality} if asset else None,
        "finding": {"id": finding.id, "title": finding.title, "cve_id": finding.cve_id, "severity": finding.severity, "verdict": finding.verdict, "risk_score": finding.risk_score} if finding else None,
        "vendor": {"id": vendor.id, "name": vendor.name, "category": vendor.category, "risk_score": vendor.risk_score} if vendor else None,
        "scan_id": m.scan_id,
        "supporting_observation": m.supporting_observation or {},
        "explanation": m.explanation,
        # Strictly separated scoring concepts (WP5)
        "source_confidence": m.source_confidence,
        "source_confidence_available": m.source_confidence is not None,
        "match_quality_score": m.match_quality_score,
        "business_relevance_score": m.business_relevance_score,
        "relevance_factors": m.relevance_factors or {},
        "freshness_status": m.freshness_status,
        "status": m.status,
        "disposition": m.disposition,
        "reviewed_by": m.reviewed_by,
        "reviewed_at": m.reviewed_at.isoformat() if m.reviewed_at else None,
        "review_reason": m.review_reason or "",
        "review_notes": m.review_notes or "",
        "first_matched_at": m.first_matched_at.isoformat() if m.first_matched_at else None,
        "last_matched_at": m.last_matched_at.isoformat() if m.last_matched_at else None,
        "audit_log_id": m.audit_log_id,
        "review_history": [
            {
                "id": r.id,
                "previous_disposition": r.previous_disposition,
                "new_disposition": r.new_disposition,
                "reviewer": r.reviewer,
                "reason": r.reason,
                "notes": r.notes,
                "audit_log_id": r.audit_log_id,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in (reviews or [])
        ],
    }


def review_threat_match(
    db: Session,
    match_id: int,
    *,
    disposition: str,
    reason: str = "",
    notes: str = "",
    actor: str = "analyst",
) -> dict:
    """Records an audited analyst disposition without deleting the underlying indicator or evidence (WP6)."""
    disp = disposition.strip().lower()
    if disp not in ALLOWED_DISPOSITIONS:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid disposition '{disposition}'. Allowed: {', '.join(sorted(ALLOWED_DISPOSITIONS))}.",
        )
    m = db.get(ThreatMatch, match_id)
    if m is None:
        raise HTTPException(status_code=404, detail=f"Threat match #{match_id} not found.")

    prev = m.disposition
    now = datetime.now(timezone.utc)
    clean_reason = reason.strip()[:500]
    clean_notes = notes.strip()[:1000]

    audit_entry = append_audit_event(
        db,
        action="threat_match_reviewed",
        target=f"threat_match:{m.id}",
        technique="analyst_decision",
        allowed=True,
        reason=f"actor={actor}; {prev}->{disp}" + (f"; reason={clean_reason[:80]}" if clean_reason else ""),
        commit=False,
    )
    m.disposition = disp
    m.reviewed_by = actor
    m.reviewed_at = now
    m.review_reason = clean_reason
    m.review_notes = clean_notes
    m.audit_log_id = audit_entry.id

    db.add(
        ThreatMatchReview(
            match_id=m.id,
            previous_disposition=prev,
            new_disposition=disp,
            reviewer=actor,
            reason=clean_reason,
            notes=clean_notes,
            audit_log_id=audit_entry.id,
            created_at=now,
        )
    )
    db.commit()
    db.refresh(m)

    reviews = db.query(ThreatMatchReview).filter_by(match_id=m.id).order_by(ThreatMatchReview.id.desc()).all()
    return serialize_threat_match(
        m,
        indicator=db.get(ThreatIndicator, m.indicator_id) if m.indicator_id else None,
        kev=db.get(KevEntry, m.kev_cve_id) if m.kev_cve_id else None,
        asset=db.get(Asset, m.asset_id) if m.asset_id else None,
        finding=db.get(Finding, m.finding_id) if m.finding_id else None,
        vendor=db.get(ThirdParty, m.third_party_id) if m.third_party_id else None,
        reviews=reviews,
    )


def get_threat_intel_overview(db: Session, *, settings: Settings) -> dict:
    sources = ensure_default_feed_sources(db, settings)
    expire_stale_indicators(db)

    indicators = db.query(ThreatIndicator).all()
    active_inds = [i for i in indicators if i.status == "active"]
    expired_inds = [i for i in indicators if i.status == "expired"]
    matches = db.query(ThreatMatch).all()
    kev_entries = db.query(KevEntry).all()

    by_type: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for i in active_inds:
        by_type[i.indicator_type] = by_type.get(i.indicator_type, 0) + 1
        by_source[i.source_name] = by_source.get(i.source_name, 0) + 1

    kev_match_findings = {m.finding_id for m in matches if m.match_category == "cve_kev_match" and m.finding_id is not None}

    return {
        "total_active_indicators": len(active_inds),
        "expired_indicators": len(expired_inds),
        "total_kev_entries": len(kev_entries),
        "indicators_by_type": by_type,
        "indicators_by_source": by_source,
        "matches_summary": {
            "total": len(matches),
            "active": sum(1 for m in matches if m.status == "active"),
            "unreviewed": sum(1 for m in matches if m.disposition == "unreviewed" and m.status == "active"),
            "confirmed": sum(1 for m in matches if m.disposition == "confirmed"),
            "rejected": sum(1 for m in matches if m.disposition == "rejected"),
            "inconclusive": sum(1 for m in matches if m.disposition == "inconclusive"),
            "needs_investigation": sum(1 for m in matches if m.disposition == "needs_investigation"),
            "kev_linked_findings": len(kev_match_findings),
        },
        "feeds": [serialize_feed_source(s, stale_hours=settings.threat_intel_stale_hours) for s in sources],
        "contains_synthetic_fixtures": any(i.is_synthetic_fixture for i in active_inds) or any(k.is_synthetic_fixture for k in kev_entries),
        "live_feeds_enabled": bool(settings.threat_intel_live_enabled),
        "governance_notice": (
            "Passive threat-intelligence correlation only. Drishti never probes IOCs, executes samples, "
            "or labels assets compromised automatically without analyst verification."
        ),
    }


def list_indicators_payload(
    db: Session,
    *,
    settings: Settings,
    indicator_type: str | None = None,
    source_name: str | None = None,
    status: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    expire_stale_indicators(db)
    q = db.query(ThreatIndicator)
    if indicator_type:
        q = q.filter(ThreatIndicator.indicator_type == indicator_type.strip().lower())
    if source_name:
        q = q.filter(ThreatIndicator.source_name == source_name.strip().lower())
    if status:
        q = q.filter(ThreatIndicator.status == status.strip().lower())
    if search:
        term = f"%{search.strip().lower()}%"
        q = q.filter(
            (ThreatIndicator.normalized_value.ilike(term))
            | (ThreatIndicator.threat_category.ilike(term))
        )
    total = q.count()
    rows = q.order_by(ThreatIndicator.ingested_at.desc(), ThreatIndicator.id.desc()).offset(offset).limit(limit).all()

    match_counts: dict[int, int] = {}
    if rows:
        ids = [r.id for r in rows]
        for tm in db.query(ThreatMatch).filter(ThreatMatch.indicator_id.in_(ids)).all():
            if tm.indicator_id is not None:
                match_counts[tm.indicator_id] = match_counts.get(tm.indicator_id, 0) + 1

    return {
        "items": [
            serialize_indicator(r, stale_hours=settings.threat_intel_stale_hours, linked_match_count=match_counts.get(r.id, 0))
            for r in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def list_threat_matches_payload(
    db: Session,
    *,
    disposition: str | None = None,
    match_category: str | None = None,
    status: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    q = db.query(ThreatMatch)
    if disposition:
        q = q.filter(ThreatMatch.disposition == disposition.strip().lower())
    if match_category:
        q = q.filter(ThreatMatch.match_category == match_category.strip().lower())
    if status:
        q = q.filter(ThreatMatch.status == status.strip().lower())

    total = q.count()
    rows = (
        q.order_by(ThreatMatch.business_relevance_score.desc(), ThreatMatch.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    ind_map = {i.id: i for i in db.query(ThreatIndicator).all()}
    kev_map = {k.cve_id: k for k in db.query(KevEntry).all()}
    asset_map = {a.id: a for a in db.query(Asset).all()}
    finding_map = {f.id: f for f in db.query(Finding).all()}
    vendor_map = {v.id: v for v in db.query(ThirdParty).all()}
    rev_by_match: dict[int, list[ThreatMatchReview]] = {}
    if rows:
        mids = [m.id for m in rows]
        for rev in db.query(ThreatMatchReview).filter(ThreatMatchReview.match_id.in_(mids)).order_by(ThreatMatchReview.id.desc()).all():
            rev_by_match.setdefault(rev.match_id, []).append(rev)

    return {
        "items": [
            serialize_threat_match(
                m,
                indicator=ind_map.get(m.indicator_id) if m.indicator_id else None,
                kev=kev_map.get(m.kev_cve_id) if m.kev_cve_id else None,
                asset=asset_map.get(m.asset_id) if m.asset_id else None,
                finding=finding_map.get(m.finding_id) if m.finding_id else None,
                vendor=vendor_map.get(m.third_party_id) if m.third_party_id else None,
                reviews=rev_by_match.get(m.id, []),
            )
            for m in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def list_feed_runs_payload(db: Session, *, source_key: str | None = None, limit: int = 50) -> list[dict]:
    q = db.query(ThreatFeedRun)
    if source_key:
        q = q.filter(ThreatFeedRun.source_key == source_key.strip().lower())
    rows = q.order_by(ThreatFeedRun.id.desc()).limit(limit).all()
    return [serialize_feed_run(r) for r in rows]
