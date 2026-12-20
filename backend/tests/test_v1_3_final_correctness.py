"""Drishti v1.3 final correctness regression tests.

Covers genuine defects fixed during final verification:
* IOC validation edge cases / type confusion / oversize rejection / defang safety.
* Explicit exact-URL correlation evidence, false-positive guards, expired-IOC handling.
* SBOM ecosystem gating, multi-interval and open-ended OSV ranges, duplicate components,
  SPDX direct/transitive dependency depth, unreferenced depth, re-ingest stale cleanup,
  malformed SBOM handling and license policy edges.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import drishti.main as main_module
from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.models import ThreatIndicator, ThreatMatch
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.engines.sbom_engine import (
    MAX_SBOM_PAYLOAD_BYTES,
    SbomParseError,
    detect_package_typosquat,
    evaluate_license_policy,
    match_component_vulnerabilities,
    parse_sbom_payload,
)
from drishti.engines.threat_intel_ioc import (
    IocValidationError,
    canonicalize_url,
    defang_indicator,
    normalize_indicator,
    refang_indicator,
)
from drishti.main import app
from drishti.services.sbom_service import ingest_sbom_document, list_sbom_overview
from drishti.services.threat_intel_ingestion import expire_stale_indicators
from drishti.services.threat_intel_service import correlate_threat_intelligence
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]
CACHE_DIR = REPO_ROOT / "data" / "cache"


def _make_env(tmp_path: Path, monkeypatch, db_name: str = "v13_correctness.db"):
    scope = tmp_path / "scope.yaml"
    scope.write_text((REPO_ROOT / "scope.lab.example.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-v13-final-correctness-test-secret-32b"
    sign_manifest(scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / db_name}",
        scope_file=scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=CACHE_DIR,
        llm_provider="none",
        auth_enabled=False,
        threat_intel_live_enabled=False,
    )
    SessionLocal = get_session_factory(cfg.db_url)
    monkeypatch.setattr(main_module, "get_settings", lambda: cfg)

    def _ov():
        with SessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = _ov
    return SessionLocal, cfg


def _extra_indicator(**kwargs) -> ThreatIndicator:
    now = datetime.now(timezone.utc)
    base = dict(
        source_name="test_fixture_extra",
        source_record_id="T-EXTRA",
        is_synthetic_fixture=True,
        threat_category="test",
        threat_tags=[],
        first_seen=now,
        last_seen=now,
        ingested_at=now,
        status="active",
        original_value=kwargs.get("normalized_value", ""),
    )
    base.update(kwargs)
    return ThreatIndicator(**base)


def test_ioc_validation_edge_cases_type_confusion_and_defang_safety():
    # Empty / whitespace / oversized inputs are rejected
    for itype, val in (
        ("domain", ""),
        ("domain", "   "),
        ("ipv4", ""),
        ("url", "https://example.test/" + "a" * 520),
        ("domain", ("a" * 63 + ".") * 5 + "test"),  # > 253 chars
        ("sha256", "a" * 65),
    ):
        with pytest.raises(IocValidationError):
            normalize_indicator(itype, val)

    # Indicator type confusion is prevented
    for itype, val in (
        ("ipv4", "example.test"),
        ("ipv6", "172.28.0.11"),
        ("domain", "172.28.0.11"),
        ("domain", "2001:db8::1"),
        ("domain", "[2001:db8::1]"),
        ("sha256", "a" * 40),
        ("sha1", "a" * 64),
        ("md5", "g" * 32),
        ("url", "ftp://example.test/resource"),
        ("url", "http://example.test:99999/x"),
        ("url", "http://user:pass@example.test/x"),
    ):
        with pytest.raises(IocValidationError):
            normalize_indicator(itype, val)

    # Valid canonicalization / IDN consistency
    assert normalize_indicator("domain", "demob\u0430nk.test")[1].startswith("xn--")
    assert normalize_indicator("domain", "DEMOBANK.TEST.") == ("domain", "demobank.test")
    assert canonicalize_url("HTTPS://KYC-PARTNER.demobank.test:443/login?next=%2F#frag") == (
        "https://kyc-partner.demobank.test/login?next=%2F"
    )
    assert canonicalize_url("http://[2001:0db8:0000:0000:0000:0000:0000:0001]:8080/Admin") == (
        "http://[2001:db8::1]:8080/Admin"
    )

    # Defanged display values are non-clickable (no raw scheme prefix, host dots bracketed)
    url_disp = defang_indicator("url", "https://legacy.demobank.test/admin?x=1")
    assert url_disp == "hxxps://legacy[.]demobank[.]test/admin?x=1"
    assert not url_disp.startswith(("http://", "https://"))
    assert defang_indicator("domain", "kyc-partner.demobank.test") == "kyc-partner[.]demobank[.]test"
    assert defang_indicator("ipv4", "198.51.100.5") == "198[.]51[.]100[.]5"


def test_exact_url_correlation_evidence_false_positives_and_expired_iocs(tmp_path: Path, monkeypatch):
    SessionLocal, cfg = _make_env(tmp_path, monkeypatch)
    try:
        with SessionLocal() as db:
            run_full_scan(db, mode="fixture", settings=cfg)

        client = TestClient(app)
        r_sync = client.post("/threat-intel/feeds/sync", json={"correlate": True})
        assert r_sync.status_code == 200

        items = client.get("/threat-intel/matches").json()["items"]
        url_matches = [m for m in items if m["match_category"] == "exact_url_match"]
        assert len(url_matches) == 1
        um = url_matches[0]
        # 1. indicator  2. matching asset/observation  3. category  4. evidence  5. persisted API result
        assert um["indicator"]["indicator_type"] == "url"
        assert um["indicator"]["defanged_value"] == "hxxp://legacy[.]demobank[.]test/admin?debug=1"
        assert um["asset"]["fqdn"] == "legacy.demobank.test"
        assert um["supporting_observation"]["matched_path"] == "/admin"
        assert um["supporting_observation"]["asset_fqdn"] == "legacy.demobank.test"
        assert um["source_confidence"] is None and um["source_confidence_available"] is False
        assert um["match_quality_score"] > 0 and um["business_relevance_score"] > 0
        assert um["relevance_factors"]["score_type"] == "deterministic_relevance_heuristic"
        assert "Potential threat association requiring investigation" in um["explanation"]
        assert "compromised" not in um["explanation"].lower()

        # Vendor / technology context matches must stay labelled as context, never exact proof
        ctx_matches = [m for m in items if m["match_category"].endswith("_associated_context")]
        assert len(ctx_matches) >= 2
        for m in ctx_matches:
            assert "context" in (m["explanation"] or "").lower()
            assert m["match_category"] not in ("exact_ip_match", "exact_url_match", "exact_hash_match")

        now = datetime.now(timezone.utc)
        with SessionLocal() as db:
            non_observed_url = _extra_indicator(
                indicator_type="url",
                normalized_value="http://legacy.demobank.test/not-exposed",
                original_value="http://legacy.demobank.test/not-exposed",
                source_record_id="T-NO-MATCH-URL",
            )
            unrelated_ip = _extra_indicator(
                indicator_type="ipv4",
                normalized_value="203.0.113.99",
                original_value="203.0.113.99",
                source_record_id="T-NO-MATCH-IP",
            )
            expired_ip = _extra_indicator(
                indicator_type="ipv4",
                normalized_value="172.28.0.11",
                original_value="172.28.0.11",
                source_record_id="T-EXPIRED-IP",
                expires_at=now - timedelta(hours=1),
            )
            db.add_all([non_observed_url, unrelated_ip, expired_ip])
            db.commit()
            ids = [non_observed_url.id, unrelated_ip.id, expired_ip.id]

            correlate_threat_intelligence(db, settings=cfg)

            # Non-observed URL, unrelated IP and expired IOC must not create matches
            for iid in ids:
                assert db.query(ThreatMatch).filter_by(indicator_id=iid).count() == 0
            assert db.get(ThreatIndicator, ids[2]).status == "expired"

            # When a previously active indicator expires, its linked matches transition to expired
            ip_match = db.query(ThreatMatch).filter_by(match_category="exact_ip_match").first()
            assert ip_match is not None and ip_match.status == "active"
            ind = db.get(ThreatIndicator, ip_match.indicator_id)
            ind.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
            db.commit()
            assert expire_stale_indicators(db) >= 1
            db.expire_all()
            refreshed = db.get(ThreatMatch, ip_match.id)
            assert refreshed.status == "expired" and refreshed.freshness_status == "expired"
            assert verify_audit_chain(db)["valid"] is True
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_sbom_ecosystem_gating_and_multirange_osv_matching(tmp_path: Path):
    # Cross-ecosystem false positive prevented: a PyPI package named jquery is not the npm library
    pypi_ids, _, _ = match_component_vulnerabilities("jquery", "3.4.1", CACHE_DIR, ecosystem="pypi")
    assert pypi_ids == []
    npm_ids, npm_sev, _ = match_component_vulnerabilities("jquery", "3.4.1", CACHE_DIR, ecosystem="npm")
    assert "GHSA-gxr4-xjj5-5px2" in npm_ids and "GHSA-jpcq-cgw6-v4j6" in npm_ids
    assert "CVE-2020-11022" in npm_ids
    assert npm_sev in ("Critical", "High", "Medium")

    # Multi-interval single range + open-ended range support
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "osv_js_seed.json").write_text(json.dumps([
        {
            "id": "GHSA-multi-interval", "aliases": [], "database_specific": {"severity": "High"},
            "affected": [{
                "package": {"ecosystem": "npm", "name": "multi-lib"},
                "ranges": [{"type": "SEMVER", "events": [
                    {"introduced": "1.0.0"}, {"fixed": "1.5.0"},
                    {"introduced": "2.0.0"}, {"fixed": "2.3.0"},
                ]}],
            }],
        },
        {
            "id": "GHSA-open-ended", "aliases": [], "database_specific": {"severity": "Low"},
            "affected": [{
                "package": {"ecosystem": "npm", "name": "open-lib"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "3.0.0"}]}],
            }],
        },
    ]), encoding="utf-8")

    assert "GHSA-multi-interval" in match_component_vulnerabilities("multi-lib", "1.2.0", cache, ecosystem="npm")[0]
    assert "GHSA-multi-interval" in match_component_vulnerabilities("multi-lib", "2.1.0", cache, ecosystem="npm")[0]
    assert "GHSA-multi-interval" not in match_component_vulnerabilities("multi-lib", "2.5.0", cache, ecosystem="npm")[0]
    assert "GHSA-open-ended" in match_component_vulnerabilities("open-lib", "3.1.0", cache, ecosystem="npm")[0]
    assert "GHSA-open-ended" not in match_component_vulnerabilities("open-lib", "2.9.9", cache, ecosystem="npm")[0]
    # Invalid / non-semver versions never match
    assert match_component_vulnerabilities("multi-lib", "not-a-version", cache, ecosystem="npm")[0] == []
    # Ecosystem mismatch does not match custom OSV advisory either
    assert match_component_vulnerabilities("multi-lib", "1.2.0", cache, ecosystem="pypi")[0] == []


def test_sbom_parse_dedupes_components_and_does_not_invent_depths():
    payload = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "metadata": {"component": {"type": "application", "bom-ref": "root", "name": "app", "version": "1.0"}},
        "components": [
            {"bom-ref": "a", "name": "jquery", "version": "3.4.1", "purl": "pkg:npm/jquery@3.4.1"},
            {"bom-ref": "a-duplicate", "name": "jquery", "version": "3.4.1", "purl": "pkg:npm/jquery@3.4.1"},
            {"bom-ref": "b", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"},
            {"bom-ref": "orphan", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"},
            {"bom-ref": "noname", "name": "", "version": "1.0.0"},
        ],
        "dependencies": [{"ref": "root", "dependsOn": ["a", "b"]}],
    }
    parsed = parse_sbom_payload(payload, cache_dir=CACHE_DIR)
    assert [c["name"] for c in parsed["components"]] == ["jquery", "lodash", "left-pad"]
    by_name = {c["name"]: c for c in parsed["components"]}
    assert by_name["jquery"]["dependency_depth"] == "direct"
    assert by_name["lodash"]["dependency_depth"] == "direct"
    # Unreferenced component is not invented as direct when a dependency graph exists
    assert by_name["left-pad"]["dependency_depth"] == "unknown"
    assert by_name["left-pad"]["evidence"]["incomplete_transitive_data"] is False


def test_spdx_relationship_graph_classifies_direct_and_transitive_correctly():
    doc = {
        "spdxVersion": "SPDX-2.3", "name": "spdx-app",
        "documentDescribes": ["SPDXRef-App"],
        "packages": [
            {"SPDXID": "SPDXRef-App", "name": "web-app", "versionInfo": "1.0.0",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/web-app@1.0.0"}]},
            {"SPDXID": "SPDXRef-Direct", "name": "jquery", "versionInfo": "3.4.1",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/jquery@3.4.1"}]},
            {"SPDXID": "SPDXRef-Trans", "name": "lodash", "versionInfo": "4.17.15",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.15"}]},
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-App"},
            {"spdxElementId": "SPDXRef-App", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Direct"},
            {"spdxElementId": "SPDXRef-Direct", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Trans"},
        ],
    }
    parsed = parse_sbom_payload(doc, cache_dir=CACHE_DIR)
    assert parsed["transitive_graph_available"] is True
    by_name = {c["name"]: c for c in parsed["components"]}
    assert by_name["web-app"]["dependency_depth"] == "direct"
    assert by_name["jquery"]["dependency_depth"] == "direct"
    assert by_name["lodash"]["dependency_depth"] == "transitive"
    assert by_name["lodash"]["parent_purl"] == "pkg:npm/jquery@3.4.1"


def test_sbom_malformed_incomplete_and_license_policy_edges():
    for bad in ("not-a-dict", {}, {"bomFormat": "CycloneDX", "components": []}, {"bomFormat": "UnknownSBOM"}):
        with pytest.raises(SbomParseError):
            parse_sbom_payload(bad, cache_dir=CACHE_DIR)
    too_many = {"bomFormat": "CycloneDX", "components": [{"name": f"p{i}", "version": "1.0.0"} for i in range(501)]}
    with pytest.raises(SbomParseError):
        parse_sbom_payload(too_many, cache_dir=CACHE_DIR)

    assert evaluate_license_policy("GPL-3.0-only") == ("GPL-3.0-only", "copyleft_review")
    assert evaluate_license_policy("MIT") == ("MIT", "none")
    assert evaluate_license_policy("NOASSERTION") == ("UNKNOWN", "unknown_license")
    assert evaluate_license_policy("Custom-License-1.0") == ("Custom-License-1.0", "review_required")
    assert detect_package_typosquat("pypi", "reqeusts") == (True, "requests")
    assert detect_package_typosquat("pypi", "requests") == (False, None)

    # Missing purl => unknown ecosystem, no invented vuln attribution/depth, invalid hash ignored
    minimal = {
        "bomFormat": "CycloneDX",
        "components": [{
            "name": "jquery", "version": "3.4.1",
            "hashes": [{"alg": "SHA-256", "content": "zzzz"}],
        }],
    }
    comp = parse_sbom_payload(minimal, cache_dir=CACHE_DIR)["components"][0]
    assert comp["ecosystem"] == "generic"
    assert comp["vuln_ids"] == []  # ecosystem unknown: do not attribute npm advisories by name alone
    assert comp["sha256"] is None
    assert comp["dependency_depth"] == "unknown"
    assert comp["evidence"]["incomplete_transitive_data"] is True


def test_sbom_ingest_replaces_stale_components_and_handles_duplicates(tmp_path: Path):
    scope = tmp_path / "scope.yaml"
    scope.write_text((REPO_ROOT / "scope.lab.example.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-v13-sbom-service-test-secret-32b"
    sign_manifest(scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'sbom_ingest.db'}",
        scope_file=scope, scope_secret=secret,
        lab_dir=REPO_ROOT / "lab", cache_dir=CACHE_DIR,
        auth_enabled=False, threat_intel_live_enabled=False,
    )
    SessionLocal = get_session_factory(cfg.db_url)

    def _payload(components, depends):
        return {
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"component": {"type": "application", "bom-ref": "root", "name": "dup-test-doc", "version": "1.0"}},
            "components": components,
            "dependencies": [{"ref": "root", "dependsOn": depends}],
        }

    with SessionLocal() as db:
        doc1 = ingest_sbom_document(db, _payload([
            {"bom-ref": "a", "name": "jquery", "version": "3.4.1", "purl": "pkg:npm/jquery@3.4.1"},
            {"bom-ref": "a2", "name": "jquery", "version": "3.4.1", "purl": "pkg:npm/jquery@3.4.1"},
            {"bom-ref": "b", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"},
        ], ["a", "b"]), settings=cfg, actor="tester")
        assert doc1["component_count"] == 2  # duplicate purl collapsed
        ov1 = list_sbom_overview(db)
        assert ov1["summary"]["total_components"] == 2

        # Re-ingest with fewer components: stale components must be removed, counts consistent
        doc2 = ingest_sbom_document(db, _payload([
            {"bom-ref": "a", "name": "jquery", "version": "3.4.1", "purl": "pkg:npm/jquery@3.4.1"},
        ], ["a"]), settings=cfg, actor="tester")
        assert doc2["component_count"] == 1
        ov2 = list_sbom_overview(db)
        assert ov2["summary"]["total_components"] == 1
        assert [c["name"] for c in ov2["components"]] == ["jquery"]
        assert verify_audit_chain(db)["valid"] is True


def test_defanged_iocs_normalize_and_unsafe_values_stay_rejected():
    """Defanged feed indicators must normalize correctly without loosening validation."""
    assert refang_indicator("hxxps://legacy[.]demobank[.]test/admin") == "https://legacy.demobank.test/admin"
    assert normalize_indicator("domain", "kyc-partner[.]demobank[.]test") == (
        "domain", "kyc-partner.demobank.test",
    )
    assert normalize_indicator("domain", "UAT[.]DemoBank(.)TEST") == ("domain", "uat.demobank.test")
    assert normalize_indicator("domain", "dev{.}demobank{.}test") == ("domain", "dev.demobank.test")
    assert normalize_indicator("ipv4", "198[.]51[.]100[.]5") == ("ipv4", "198.51.100.5")
    assert normalize_indicator("url", "hxxps://legacy[.]demobank[.]test/admin?debug=1") == (
        "url", "https://legacy.demobank.test/admin?debug=1",
    )
    assert normalize_indicator("url", "HXXP[:]//legacy[.]demobank[.]test:8080/admin") == (
        "url", "http://legacy.demobank.test:8080/admin",
    )
    # Display round-trip: defang -> refang returns the canonical value.
    assert refang_indicator(defang_indicator("url", "https://legacy.demobank.test/admin")) == (
        "https://legacy.demobank.test/admin"
    )

    # Refanging must not loosen validation.
    for itype, val in (
        ("url", "hxxp://"),
        ("url", "hxxp://legacy[.]demobank[.]test/" + "a" * 520),
        ("url", "ftp[:]//legacy[.]demobank[.]test/x"),
        ("url", "hxxps://user:pass@legacy[.]demobank[.]test/x"),
        ("domain", "198[.]51[.]100[.]5"),
        ("domain", "bad[.]"),
        ("sha256", "a" * 65),
    ):
        with pytest.raises(IocValidationError):
            normalize_indicator(itype, val)


def test_sbom_git_ranges_conservative_and_spdx_described_by_with_fallback(tmp_path: Path):
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "osv_js_seed.json").write_text(json.dumps([
        {
            "id": "GHSA-git-only", "aliases": [], "database_specific": {"severity": "High"},
            "affected": [{
                "package": {"ecosystem": "npm", "name": "git-only-lib"},
                "ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abcdef123456"}]}],
            }],
        },
        {
            "id": "GHSA-git-plus-semver", "aliases": [], "database_specific": {"severity": "High"},
            "affected": [{
                "package": {"ecosystem": "npm", "name": "mixed-lib"},
                "ranges": [
                    {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "deadbeef"}]},
                    {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.4.0"}]},
                ],
            }],
        },
    ]), encoding="utf-8")

    # GIT ranges are skipped conservatively: commit hashes never fabricate a version match.
    assert match_component_vulnerabilities("git-only-lib", "1.0.0", cache, ecosystem="npm")[0] == []
    assert match_component_vulnerabilities("mixed-lib", "0.9.0", cache, ecosystem="npm")[0] == []
    assert match_component_vulnerabilities("mixed-lib", "1.5.0", cache, ecosystem="npm")[0] == []
    mixed_ids = match_component_vulnerabilities("mixed-lib", "1.2.0", cache, ecosystem="npm")[0]
    assert "GHSA-git-plus-semver" in mixed_ids
    assert "GHSA-git-only" not in mixed_ids

    # SPDX DESCRIBED_BY resolves the document root and direct/transitive depths.
    doc_described_by = {
        "spdxVersion": "SPDX-2.3", "name": "spdx-described-by",
        "packages": [
            {"SPDXID": "SPDXRef-App", "name": "web-app", "versionInfo": "1.0.0",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/web-app@1.0.0"}]},
            {"SPDXID": "SPDXRef-Direct", "name": "jquery", "versionInfo": "3.4.1",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/jquery@3.4.1"}]},
            {"SPDXID": "SPDXRef-Trans", "name": "lodash", "versionInfo": "4.17.15",
             "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.15"}]},
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-App", "relationshipType": "DESCRIBED_BY", "relatedSpdxElement": "SPDXRef-DOCUMENT"},
            {"spdxElementId": "SPDXRef-App", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Direct"},
            {"spdxElementId": "SPDXRef-Direct", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Trans"},
        ],
    }
    parsed = parse_sbom_payload(doc_described_by, cache_dir=CACHE_DIR)
    by_name = {c["name"]: c for c in parsed["components"]}
    assert by_name["web-app"]["dependency_depth"] == "direct"
    assert by_name["jquery"]["dependency_depth"] == "direct"
    assert by_name["lodash"]["dependency_depth"] == "transitive"
    assert by_name["lodash"]["parent_purl"] == "pkg:npm/jquery@3.4.1"

    # Documented fallback: with no root descriptor relationship at all, graph roots are used.
    doc_fallback = dict(doc_described_by)
    doc_fallback["relationships"] = doc_described_by["relationships"][1:]
    parsed_fb = parse_sbom_payload(doc_fallback, cache_dir=CACHE_DIR)
    fb_by_name = {c["name"]: c for c in parsed_fb["components"]}
    assert fb_by_name["web-app"]["dependency_depth"] == "direct"
    assert fb_by_name["jquery"]["dependency_depth"] == "direct"
    assert fb_by_name["lodash"]["dependency_depth"] == "transitive"


def test_sbom_payload_size_cap_and_connector_url_restrictions(tmp_path: Path, monkeypatch):
    # Parser-level payload byte cap (component-count cap is covered separately)
    oversized = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "metadata": {"padding": "x" * (MAX_SBOM_PAYLOAD_BYTES + 100)},
        "components": [{"name": "jquery", "version": "3.4.1"}],
    }
    with pytest.raises(SbomParseError):
        parse_sbom_payload(oversized, cache_dir=CACHE_DIR)

    SessionLocal, cfg = _make_env(tmp_path, monkeypatch, db_name="v13_limits.db")
    try:
        with SessionLocal() as db:
            run_full_scan(db, mode="fixture", settings=cfg)

        client = TestClient(app)
        # Request-level guard rejects declared oversized SBOM uploads before parsing (413)
        huge_body = (
            b'{"payload": {"bomFormat": "CycloneDX", "components": [{"name": "'
            + b"y" * (MAX_SBOM_PAYLOAD_BYTES + 600_000)
            + b'"}]}}'
        )
        r_big = client.post(
            "/sbom/ingest",
            content=huge_body,
            headers={"Content-Type": "application/json", "Content-Length": str(len(huge_body))},
        )
        assert r_big.status_code == 413, r_big.text
        # Normal-size invalid SBOM still returns 422 (guard does not mask schema validation)
        r_small = client.post("/sbom/ingest", json={"payload": {"bomFormat": "UnknownSBOM"}})
        assert r_small.status_code == 422

        # Connector target URL restriction: only https:// or local:// are accepted
        for bad_url in (
            "http://siem.example.test/events",
            "ftp://siem.example.test/events",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_x",
        ):
            r_bad = client.patch("/integrations/soar_webhook_stub", json={"target_url": bad_url})
            assert r_bad.status_code == 422, (bad_url, r_bad.text)
        r_https = client.patch(
            "/integrations/soar_webhook_stub",
            json={"target_url": "https://soar.example.test/webhook"},
        )
        assert r_https.status_code == 200 and r_https.json()["target_url"] == "https://soar.example.test/webhook"
        r_local = client.patch(
            "/integrations/siem_local_test",
            json={"target_url": "local://drishti/integrations/test-receiver"},
        )
        assert r_local.status_code == 200
    finally:
        app.dependency_overrides.pop(get_db, None)
