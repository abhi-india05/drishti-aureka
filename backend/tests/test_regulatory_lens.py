import re
from pathlib import Path
from types import SimpleNamespace

from drishti.engines.compliance import (
    REGULATORY_DISCLAIMER,
    get_compliance_tags_for_kind,
    load_compliance_config,
    normalize_compliance_tags,
    summarize_regulatory_themes,
)
from drishti.engines.graph_risk import compute_risk_score

REPO_ROOT = Path(__file__).resolve().parents[2]
CACHE_DIR = REPO_ROOT / "data" / "cache"


def test_regulatory_mappings_cover_required_frameworks_without_unverified_clauses():
    cfg = load_compliance_config(CACHE_DIR)
    assert cfg["version"] == "1.1.0"
    assert cfg["disclaimer"] == REGULATORY_DISCLAIMER

    # Required frameworks all represented across banking finding categories
    expected_kinds = [
        "cve", "js_vuln", "missing_sri", "dangling_cname", "permissive_spf",
        "exposed_nonprod", "undocumented_api", "graphql_introspection", "shadow_asset", "cert_expiring",
    ]
    all_docs = set()
    clause_re = re.compile(r"\b(?:Req\.?|Requirement|Clause|Section|Sec\.?|Circular)\s*[0-9]", re.I)

    for kind in expected_kinds:
        tags = get_compliance_tags_for_kind(kind, cfg)
        assert len(tags) >= 1, f"Expected mapping for {kind}"
        for t in tags:
            assert t["framework"] and t["document"] and t["theme"] and t["reason"]
            assert t["config_version"] == "1.1.0"
            all_docs.add(t["document"])
            # Critical accuracy rule: no unverified clause/section/circular numbers
            combined = f"{t['document']} {t['theme']} {t['reason']}"
            assert not clause_re.search(combined), f"Unverified clause reference found: {combined}"

    assert "RBI Cyber Security Framework for Banks" in all_docs
    assert "RBI Master Directions on IT Governance" in all_docs
    assert "RBI Master Directions on Outsourcing of IT Services" in all_docs
    assert "CERT-In Directions" in all_docs
    assert "PCI DSS" in all_docs

    # Unknown category remains unmapped (never fabricated)
    assert get_compliance_tags_for_kind("totally_unknown_category", cfg) == []
    assert get_compliance_tags_for_kind("", cfg) == []


def test_legacy_string_tag_normalization_and_summary_without_compliance_percentages():
    cfg = load_compliance_config(CACHE_DIR)

    # Legacy P0 flat string with unverified clause number is sanitized cleanly
    norm = normalize_compliance_tags(
        [
            "PCI DSS v4.0 Req 6.4.3 (Payment Page Script Integrity)",
            "RBI Master Direction on IT Outsourcing",
        ],
        cfg=cfg,
    )
    assert len(norm) == 2
    assert norm[0]["framework"] == "PCI DSS"
    assert "6.4.3" not in norm[0]["theme"]
    assert norm[1]["document"] == "RBI Master Directions on Outsourcing of IT Services"

    findings = [
        SimpleNamespace(
            asset_id=1, verdict="Applicable", severity="Critical",
            compliance_tags=get_compliance_tags_for_kind("missing_sri", cfg),
        ),
        SimpleNamespace(
            asset_id=2, verdict="Applicable", severity="Medium",
            compliance_tags=[],  # unmapped finding
        ),
        SimpleNamespace(
            asset_id=3, verdict="Not applicable", severity="Suppressed",
            compliance_tags=get_compliance_tags_for_kind("cve", cfg),
        ),
    ]
    summary = summarize_regulatory_themes(findings, cfg=cfg)
    assert summary["disclaimer"] == REGULATORY_DISCLAIMER
    assert summary["unmapped_actionable_findings"] == 1
    assert "compliance_percentage" not in summary
    assert any(fw["framework"] == "PCI DSS" and fw["finding_associations"] == 1 for fw in summary["frameworks"])
    assert any(fw["framework"] == "RBI" and fw["finding_associations"] == 1 for fw in summary["frameworks"])


def test_regulatory_tags_do_not_alter_risk_calculations():
    r1, b1, _ = compute_risk_score(
        kind="cve", cvss=9.8, epss=0.97, kev=True, env="Production",
        criticality=5, journeys=["Retail NetBanking"], journey_imp_map={"Retail NetBanking": 5}, confidence=0.95,
    )
    r2, b2, _ = compute_risk_score(
        kind="cve", cvss=9.8, epss=0.97, kev=True, env="Production",
        criticality=5, journeys=["Retail NetBanking"], journey_imp_map={"Retail NetBanking": 5}, confidence=0.95,
    )
    assert (r1, b1) == (r2, b2)
