import ast
import hashlib
from pathlib import Path
from unittest.mock import patch

from drishti.collectors.web_tls import MAX_JS_SCRIPT_BYTES, fetch_in_scope_script_metadata
from drishti.core.config import Settings
from drishti.core.db import get_session_factory
from drishti.core.models import Finding, Technology
from drishti.core.scope_guard import ScopeGuard, sign_manifest
from drishti.engines.js_osv import (
    UNKNOWN_VERSION_CONFIDENCE_CAP,
    fingerprint_js_libraries,
    load_js_signatures,
    load_osv_cache,
    match_osv_for_js_library,
    version_in_osv_ranges,
)
from drishti.stages.orchestrator import run_full_scan

REPO_ROOT = Path(__file__).resolve().parents[2]
CACHE_DIR = REPO_ROOT / "data" / "cache"


def test_js_catalog_covers_all_seven_libraries_and_three_fingerprint_methods():
    sigs = load_js_signatures(CACHE_DIR)
    products = {s["product"] for s in sigs}
    assert {"jquery", "lodash", "bootstrap", "angular", "moment", "dompurify", "handlebars"}.issubset(products)

    lodash_body = b"/**\n * @license\n * Lodash 4.17.15 <https://lodash.com/>\n */\nwindow._ = { VERSION: '4.17.15' };"
    lodash_sha = hashlib.sha256(lodash_body).hexdigest()

    scripts = [
        # 1. SHA-256 + banner + URL (lodash 4.17.15)
        {"src": "http://vendor-cdn.demobank.test/static/vendor-bundle.js", "sha256": lodash_sha, "banner_head": lodash_body.decode()},
        # 2. Banner-only detection (angular 1.8.2 on opaque filename)
        {"src": "http://vendor-cdn.demobank.test/static/app-chunk-1.js", "banner_head": "/* AngularJS v1.8.2 (c) 2010-2020 Google */"},
        # 3. URL-only passive detection (out-of-scope CDN, zero fetch)
        {"src": "https://cdn.jsdelivr.net/npm/handlebars@4.7.6/dist/handlebars.min.js"},
        {"src": "https://cdn.jsdelivr.net/npm/dompurify@2.5.3/dist/purify.min.js"},
        {"src": "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"},
        # 4. Versionless library (unknown version -> confidence <= 0.45)
        {"src": "https://cdn.example.net/assets/moment.min.js"},
        # 5. Unrelated custom scripts (must NOT false-positive)
        {"src": "https://cdn.example.net/assets/my-jquery-analytics-helper.js"},
        {"src": "https://cdn.example.net/assets/custom-moment-tracker.js"},
    ]

    detected = {t["product"]: t for t in fingerprint_js_libraries(scripts, sigs)}
    assert "lodash" in detected
    assert detected["lodash"]["version"] == "4.17.15"
    assert detected["lodash"]["fingerprint_method"] == "sha256_hash"
    assert detected["lodash"]["confidence"] >= 0.95

    assert "angular" in detected
    assert detected["angular"]["version"] == "1.8.2"
    assert detected["angular"]["fingerprint_method"] == "banner_regex"

    assert "handlebars" in detected and detected["handlebars"]["version"] == "4.7.6"
    assert detected["handlebars"]["fingerprint_method"] == "url_pattern"

    assert "dompurify" in detected and detected["dompurify"]["version"] == "2.5.3"
    assert "bootstrap" in detected and detected["bootstrap"]["version"] == "5.3.3"

    # Unknown version handling
    assert "moment" in detected
    assert detected["moment"]["version"] is None
    assert detected["moment"]["confidence"] <= UNKNOWN_VERSION_CONFIDENCE_CAP

    # False-positive control: unrelated helper filenames must not trigger jQuery
    assert "jquery" not in detected


def test_osv_semver_boundaries_patched_versions_and_unknown_version_cap():
    osv = load_osv_cache(CACHE_DIR)
    assert len(osv) >= 10

    # Range boundary checks: fixed version is exclusive (< fixed)
    ranges = [{"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "3.5.0"}]}]
    assert version_in_osv_ranges("3.4.9", ranges)[0] is True
    assert version_in_osv_ranges("3.5.0", ranges)[0] is False
    assert version_in_osv_ranges("1.1.9", ranges)[0] is False

    # Vulnerable lodash 4.17.15 -> matches GHSA-p6mc-m468-83gw & GHSA-35jh-r3h4-6jhm (NOT <4.17.12)
    vuln_lodash = match_osv_for_js_library(
        {"product": "lodash", "npm_package": "lodash", "version": "4.17.15", "upstream_version": "4.17.15", "confidence": 0.92, "source_url": "https://cdn/lodash-4.17.15.js", "fingerprint_method": "url_pattern"},
        osv,
    )
    osv_ids = {m["osv_id"] for m in vuln_lodash}
    assert osv_ids == {"GHSA-p6mc-m468-83gw", "GHSA-35jh-r3h4-6jhm"}
    assert all(m["verdict"] == "Applicable" for m in vuln_lodash)

    # Patched versions -> ZERO actionable findings
    assert match_osv_for_js_library({"product": "lodash", "version": "4.17.21", "upstream_version": "4.17.21", "confidence": 0.95}, osv) == []
    assert match_osv_for_js_library({"product": "bootstrap", "version": "5.3.3", "upstream_version": "5.3.3", "confidence": 0.95}, osv) == []
    assert match_osv_for_js_library({"product": "jquery", "version": "3.7.1", "upstream_version": "3.7.1", "confidence": 0.95}, osv) == []
    assert match_osv_for_js_library({"product": "dompurify", "version": "3.1.3", "upstream_version": "3.1.3", "confidence": 0.95}, osv) == []

    # Unknown version -> Likely verdict, confidence <= 0.45, clear "version unverified" explanation
    unk_moment = match_osv_for_js_library(
        {"product": "moment", "npm_package": "moment", "version": None, "upstream_version": None, "confidence": 0.40, "source_url": "https://cdn/moment.min.js", "fingerprint_method": "url_presence_unverified"},
        osv,
    )
    assert len(unk_moment) >= 1
    for m in unk_moment:
        assert m["verdict"] == "Likely"
        assert m["confidence"] <= 0.45
        assert "version unverified" in m["rationale"].lower()


def test_out_of_scope_script_host_makes_zero_network_calls_and_in_scope_caps_size(tmp_path: Path):
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-day3-js-scope-secret-32-bytes"
    sign_manifest(test_scope, secret)
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'js_scope.db'}")

    with SessionLocal() as db:
        guard = ScopeGuard(test_scope, secret, db)

        # Out-of-scope CDN script MUST NOT invoke scoped_request or touch sockets/DNS
        with patch("drishti.collectors.web_tls.scoped_request") as mock_req:
            meta = fetch_in_scope_script_metadata(
                "https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js",
                "https://www.demobank.test/",
                guard,
                technique="active_lab",
            )
            mock_req.assert_not_called()
            assert meta["fetched"] is False
            assert meta["skip_reason"] == "out_of_scope_url_only"

        # In-scope script invokes scoped_request with max_response_bytes <= 256 KB
        class _FakeResp:
            status_code = 200
            content = b"/*! jQuery v3.4.1 */"

        with patch("drishti.collectors.web_tls.scoped_request", return_value=_FakeResp()) as mock_req:
            meta_in = fetch_in_scope_script_metadata(
                "http://vendor-cdn.demobank.test:8001/cdn/jquery-3.4.1.min.js",
                "https://www.demobank.test/",
                guard,
                technique="active_lab",
            )
            assert mock_req.call_count == 1
            _, kwargs = mock_req.call_args
            assert kwargs["max_response_bytes"] <= 262_144
            assert kwargs["max_response_bytes"] == MAX_JS_SCRIPT_BYTES
            assert meta_in["fetched"] is True
            assert meta_in["sha256"] == hashlib.sha256(b"/*! jQuery v3.4.1 */").hexdigest()


def test_zero_javascript_execution_in_js_osv_and_collector():
    """Static AST check confirming neither js_osv.py nor web_tls.py uses eval/exec/subprocess."""
    forbidden_calls = {"eval", "exec", "compile", "__import__"}
    for rel in ("backend/drishti/engines/js_osv.py", "backend/drishti/collectors/web_tls.py"):
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in ("subprocess", "playwright", "selenium", "pyppeteer")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in forbidden_calls


def test_e2e_scan_enriches_jquery_with_osv_without_duplicate_findings(tmp_path: Path):
    test_scope = tmp_path / "scope.yaml"
    template_scope = REPO_ROOT / "scope.lab.example.yaml"
    if not template_scope.exists():
        template_scope = REPO_ROOT / "scope.yaml"
    test_scope.write_text(template_scope.read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-day3-osv-dedup-secret-32-bytes"
    sign_manifest(test_scope, secret)
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'osv_e2e.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=CACHE_DIR,
        llm_provider="none",
    )
    SessionLocal = get_session_factory(cfg.db_url)
    with SessionLocal() as db:
        scan = run_full_scan(db, mode="fixture", settings=cfg)
        assert scan.status == "completed"

        jq_techs = db.query(Technology).filter_by(product="jquery", status="active").all()
        assert len(jq_techs) >= 2
        assert all(t.source_url and t.fingerprint_method for t in jq_techs)

        # jQuery CVE-2020-11022/11023 should be enriched with GHSA OSV IDs without duplicate js_vuln rows
        jq_cve_findings = db.query(Finding).filter(Finding.cve_id.in_(["CVE-2020-11022", "CVE-2020-11023"])).all()
        assert len(jq_cve_findings) == 4  # 2 CVEs x (www + netbanking)
        for f in jq_cve_findings:
            assert (f.signals or {}).get("osv_id") in ("GHSA-gxr4-xjj5-5px2", "GHSA-jpcq-cgw6-v4j6")
            assert (f.signals or {}).get("fingerprint_method") == "url_pattern"

        dup_js_vulns = db.query(Finding).filter(Finding.kind == "js_vuln", Finding.title.like("%GHSA-gxr4%")).all()
        assert dup_js_vulns == []
