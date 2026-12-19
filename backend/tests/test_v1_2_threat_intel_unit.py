"""Drishti v1.2 Unit Tests: IOC Normalization, CVE Validation, Feed Schema Parsing, Freshness & Relevance Separation."""

from datetime import datetime, timedelta, timezone
import pytest

from drishti.engines.threat_intel_ioc import (
    IocValidationError,
    canonicalize_url,
    defang_indicator,
    normalize_cve_id,
    normalize_indicator,
    normalize_source_confidence,
    sanitize_metadata,
)
from drishti.engines.threat_intel_scoring import (
    compute_feed_freshness,
    compute_freshness_status,
    evaluate_match_scores,
)
from drishti.services.threat_intel_adapters import (
    FeedTransportError,
    parse_cisa_kev_records,
    parse_threatfox_records,
)


def test_ioc_normalization_validates_all_supported_types_and_rejects_malformed():
    assert normalize_indicator("ipv4", " 172.28.0.11 ") == ("ipv4", "172.28.0.11")
    assert normalize_indicator("ipv6", "2001:0db8:0000:0000:0000:0000:0000:0042") == ("ipv6", "2001:db8::42")
    assert normalize_indicator("domain", "KYC-PARTNER.demobank.test.") == ("domain", "kyc-partner.demobank.test")
    assert normalize_indicator("domain", "demob\u0430nk.test")[1].startswith("xn--")
    assert normalize_indicator("url", "HTTP://LEGACY.demobank.test:80/admin?x=1#frag") == (
        "url",
        "http://legacy.demobank.test/admin?x=1",
    )
    assert normalize_indicator("sha256", "A" * 64) == ("sha256", "a" * 64)
    assert normalize_indicator("sha1", "B" * 40) == ("sha1", "b" * 40)
    assert normalize_indicator("md5", "C" * 32) == ("md5", "c" * 32)

    assert defang_indicator("url", "https://bad.example.test/login") == "hxxps://bad[.]example[.]test/login"
    assert defang_indicator("ipv4", "198.51.100.5") == "198[.]51[.]100[.]5"

    # Malformed / arbitrary text / embedded credentials rejected
    for bad_type, bad_val in (
        ("ipv4", "not-an-ip"),
        ("ipv4", "999.1.1.1"),
        ("ipv6", "fe80::1%eth0"),
        ("domain", "just arbitrary text with spaces"),
        ("domain", "172.28.0.11"),
        ("domain", "2001:db8::1"),
        ("domain", "[2001:db8::1]"),
        ("domain", ""),
        ("url", "https://example.test/" + "a" * 600),
        ("url", "javascript:alert(1)"),
        ("url", "https://user:pass@evil.test/steal"),
        ("sha256", "deadbeef"),
        ("md5", "z" * 32),
        ("unknown", "abc"),
    ):
        with pytest.raises(IocValidationError):
            normalize_indicator(bad_type, bad_val)


def test_cve_normalization_metadata_redaction_and_source_confidence():
    assert normalize_cve_id("cve-2021-41773") == "CVE-2021-41773"
    with pytest.raises(IocValidationError):
        normalize_cve_id("NOT-A-CVE-123")

    assert normalize_source_confidence(None) is None
    assert normalize_source_confidence("") is None
    assert normalize_source_confidence(85) == 85
    assert normalize_source_confidence(140) == 100

    redacted = sanitize_metadata({"api_key": "secret-123", "campaign": "demo", "password": "pw"})
    assert redacted["api_key"] == "<redacted>"
    assert redacted["password"] == "<redacted>"
    assert redacted["campaign"] == "demo"


def test_adapter_schema_parsers_for_cisa_kev_and_threatfox():
    rel_dt, vulns = parse_cisa_kev_records({
        "dateReleased": "2026-12-18T00:00:00Z",
        "vulnerabilities": [{"cveID": "CVE-2021-41773", "vendorProject": "Apache"}],
    })
    assert rel_dt is not None and len(vulns) == 1
    with pytest.raises(FeedTransportError):
        parse_cisa_kev_records({"wrong": True})

    tf = parse_threatfox_records({
        "query_status": "ok",
        "data": [
            {"id": "101", "ioc_type": "ip:port", "ioc": "198.51.100.7:443", "confidence_level": 80, "tags": ["c2"]},
            {"id": "102", "ioc_type": "domain", "ioc": "bad.example.test", "confidence_level": 90, "tags": ["phish"]},
        ],
    })
    assert len(tf) == 2 and tf[0]["indicator_type"] == "ipv4" and tf[0]["value"] == "198.51.100.7"
    with pytest.raises(FeedTransportError):
        parse_threatfox_records({"query_status": "illegal_query"})


def test_relevance_scoring_separates_source_confidence_match_quality_and_business_relevance():
    now = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
    assert compute_freshness_status(observed_at=now - timedelta(hours=2), now=now) == "fresh"
    assert compute_freshness_status(observed_at=now - timedelta(days=5), stale_hours=48, now=now) == "aging"
    assert compute_freshness_status(observed_at=now - timedelta(days=20), stale_hours=48, now=now) == "stale"
    assert compute_freshness_status(observed_at=now, expires_at=now - timedelta(minutes=1), now=now) == "expired"
    assert compute_feed_freshness(last_success_at=None)["freshness_status"] == "never_synced"

    # Unavailable source confidence stays None (never fabricated!)
    no_conf = evaluate_match_scores(
        match_category="exact_url_match",
        source_name="offline_fixture",
        source_confidence=None,
        freshness_status="fresh",
        asset_criticality=5,
        asset_env="Production",
        finding_severity="High",
    )
    assert no_conf["source_confidence"] is None
    assert no_conf["relevance_factors"]["source_confidence_available"] is False
    assert no_conf["match_quality_score"] > 0 and no_conf["business_relevance_score"] > 0

    # Expired indicator reduces business relevance cleanly vs fresh indicator
    fresh_s = evaluate_match_scores(
        match_category="exact_ip_match", source_name="offline_fixture", source_confidence=85,
        freshness_status="fresh", asset_criticality=4, asset_env="Production", finding_severity="High",
    )
    exp_s = evaluate_match_scores(
        match_category="exact_ip_match", source_name="offline_fixture", source_confidence=85,
        freshness_status="expired", asset_criticality=4, asset_env="Production", finding_severity="High",
    )
    assert fresh_s["business_relevance_score"] > exp_s["business_relevance_score"]

    # KEV match does not double-count severity + KEV beyond cap
    kev_s = evaluate_match_scores(
        match_category="cve_kev_match", source_name="cisa_kev_fixture", source_confidence=95,
        freshness_status="fresh", asset_criticality=5, asset_env="Production",
        finding_severity="Critical", is_kev_listed=True, known_ransomware_use=True,
    )
    assert kev_s["business_relevance_score"] <= 100.0
    assert "no duplicate risk score" in kev_s["relevance_factors"]["risk_context_note"].lower()
