"""Deterministic Threat Intelligence Freshness, Match Quality & Business Relevance Engine (v1.2 WP5).

Explicit separation of three concepts (never collapsed into one opaque number):
1. ``source_confidence``: Provided by the upstream source (0..100) or ``None`` if unavailable.
2. ``match_quality_score``: Deterministic measure (0..100) of correlation exactness & provenance.
3. ``business_relevance_score``: Deterministic contextual prioritization score (0..100) combining
   match quality, indicator freshness, asset exposure/criticality, vulnerability severity/KEV,
   and third-party criticality — always explained via ``relevance_factors``.

Note: Scores are deterministic triage heuristics, NOT calibrated statistical probabilities.
"""

from __future__ import annotations

from datetime import datetime, timezone

MATCH_QUALITY_BASE: dict[str, float] = {
    "exact_ip_match": 95.0,
    "exact_domain_match": 95.0,
    "normalized_domain_match": 90.0,
    "exact_url_match": 92.0,
    "exact_hash_match": 98.0,
    "cve_kev_match": 95.0,
    "vendor_associated_context": 75.0,
    "technology_associated_context": 65.0,
}

SOURCE_PROVENANCE_BONUS: dict[str, float] = {
    "cisa_kev_live": 10.0,
    "cisa_kev_fixture": 8.0,
    "threatfox_public": 7.0,
    "offline_fixture": 5.0,
}

FRESHNESS_WEIGHT: dict[str, float] = {
    "fresh": 1.0,
    "aging": 0.85,
    "stale": 0.65,
    "expired": 0.35,
}

SEVERITY_SCORE: dict[str, float] = {
    "Critical": 100.0,
    "High": 80.0,
    "Medium": 55.0,
    "Low": 30.0,
    "Info": 15.0,
}


def compute_freshness_status(
    *,
    observed_at: datetime | None,
    expires_at: datetime | None = None,
    stale_hours: int = 48,
    now: datetime | None = None,
) -> str:
    ts = now or datetime.now(timezone.utc)
    if expires_at is not None:
        exp = expires_at if expires_at.tzinfo is not None else expires_at.replace(tzinfo=timezone.utc)
        if exp <= ts:
            return "expired"
    if observed_at is None:
        return "stale"
    obs = observed_at if observed_at.tzinfo is not None else observed_at.replace(tzinfo=timezone.utc)
    age_hours = max(0.0, (ts - obs).total_seconds() / 3600.0)
    if age_hours <= stale_hours:
        return "fresh"
    if age_hours <= stale_hours * 4:
        return "aging"
    return "stale"


def compute_feed_freshness(
    *,
    last_success_at: datetime | None,
    stale_hours: int = 48,
    now: datetime | None = None,
) -> dict:
    ts = now or datetime.now(timezone.utc)
    if last_success_at is None:
        return {"freshness_status": "never_synced", "age_hours": None}
    ls = last_success_at if last_success_at.tzinfo is not None else last_success_at.replace(tzinfo=timezone.utc)
    age_h = round(max(0.0, (ts - ls).total_seconds() / 3600.0), 2)
    if age_h <= stale_hours:
        st = "fresh"
    elif age_h <= stale_hours * 3:
        st = "aging"
    else:
        st = "stale"
    return {"freshness_status": st, "age_hours": age_h}


def evaluate_match_scores(
    *,
    match_category: str,
    source_name: str,
    source_confidence: int | None,
    freshness_status: str,
    asset_criticality: int | None = None,
    asset_env: str | None = None,
    asset_is_shadow: bool = False,
    finding_severity: str | None = None,
    is_kev_listed: bool = False,
    known_ransomware_use: bool = False,
    vendor_criticality: int | None = None,
    evidence_complete: bool = True,
) -> dict:
    """Returns strictly separated source_confidence, match_quality_score, business_relevance_score, and factor breakdown."""
    base_quality = MATCH_QUALITY_BASE.get(match_category, 60.0)
    prov_bonus = SOURCE_PROVENANCE_BONUS.get(source_name, 4.0)
    ev_penalty = 0.0 if evidence_complete else -10.0
    match_quality = round(min(100.0, max(10.0, base_quality + (prov_bonus * 0.5) + ev_penalty)), 1)

    # Exposure & asset criticality factor (0..100)
    crit_val = max(1, min(5, int(asset_criticality or 3)))
    env_norm = (asset_env or "Unknown").strip()
    exposure_score = (crit_val / 5.0) * 75.0
    if env_norm == "Production":
        exposure_score += 20.0
    elif env_norm not in ("Unknown", ""):
        exposure_score += 12.0
    if asset_is_shadow:
        exposure_score += 10.0
    exposure_score = min(100.0, round(exposure_score, 1))

    # Vulnerability / KEV / severity factor (avoids double-counting KEV + CVE severity!)
    sev_score = SEVERITY_SCORE.get(str(finding_severity or "Medium"), 55.0)
    if is_kev_listed:
        # Take max(severity, 88) plus modest ransomware boost rather than summing both full values
        vuln_factor = max(sev_score, 88.0) + (8.0 if known_ransomware_use else 0.0)
        vuln_factor = min(100.0, round(vuln_factor, 1))
    else:
        vuln_factor = sev_score

    vendor_factor = round((max(1, min(5, int(vendor_criticality or 3))) / 5.0) * 100.0, 1) if vendor_criticality else 0.0
    fresh_mult = FRESHNESS_WEIGHT.get(freshness_status, 0.70)

    # Deterministic weighted combination (scaled cleanly by freshness)
    if vendor_criticality:
        raw_relevance = (
            0.35 * match_quality
            + 0.25 * exposure_score
            + 0.20 * vendor_factor
            + 0.20 * vuln_factor
        )
    else:
        raw_relevance = (
            0.40 * match_quality
            + 0.30 * exposure_score
            + 0.30 * vuln_factor
        )
    business_relevance = round(min(100.0, max(5.0, raw_relevance * fresh_mult)), 1)

    # Proportionate risk context annotation (capped; never double-counts KEV already priced into CVE risk)
    risk_context_note = (
        "KEV exploitation context already factored into finding prioritization; no duplicate risk score added."
        if is_kev_listed
        else (
            "Potential threat association requiring analyst verification; does not automatically assert compromise."
        )
    )

    factors = {
        "score_type": "deterministic_relevance_heuristic",
        "source_confidence_available": source_confidence is not None,
        "source_confidence_value": source_confidence,
        "match_category": match_category,
        "match_quality_score": match_quality,
        "freshness_status": freshness_status,
        "freshness_multiplier": fresh_mult,
        "asset_exposure_factor": exposure_score,
        "vulnerability_severity_factor": vuln_factor,
        "vendor_criticality_factor": vendor_factor if vendor_criticality else None,
        "kev_listed": is_kev_listed,
        "known_ransomware_use": known_ransomware_use,
        "provenance_source": source_name,
        "risk_context_note": risk_context_note,
    }

    return {
        "source_confidence": source_confidence,
        "match_quality_score": match_quality,
        "business_relevance_score": business_relevance,
        "relevance_factors": factors,
    }
