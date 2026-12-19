"""SBOM Parsing, Dependency Graph, License Policy, Typosquatting & Offline Vuln Engine (Phase 3)."""

from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from pathlib import Path
from packaging.version import InvalidVersion, Version

MAX_SBOM_COMPONENTS = 500

POPULAR_PACKAGES: dict[str, tuple[str, ...]] = {
    "npm": ("jquery", "lodash", "react", "react-dom", "express", "axios", "moment", "bootstrap", "angular", "dompurify", "handlebars", "webpack", "typescript", "next"),
    "pypi": ("requests", "fastapi", "uvicorn", "sqlalchemy", "pydantic", "cryptography", "django", "flask", "numpy", "pandas", "scikit-learn", "urllib3", "pyyaml", "httpx"),
    "maven": ("log4j-core", "spring-core", "spring-boot", "jackson-databind", "commons-collections", "netty-all"),
}

COPYLEFT_LICENSES = ("gpl", "agpl", "lgpl", "sspl")
PERMISSIVE_LICENSES = ("mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "isc", "mpl-2.0", "unlicense")


class SbomParseError(ValueError):
    """Raised when an uploaded SBOM JSON is malformed or unsupported."""


def _extract_ecosystem_from_purl(purl: str) -> str:
    m = re.match(r"^pkg:([a-z0-9_+-]+)/", (purl or "").strip().lower())
    return m.group(1) if m else "unknown"


def evaluate_license_policy(license_id: str | None) -> tuple[str, str]:
    clean = str(license_id or "").strip()
    if not clean or clean.upper() in ("UNKNOWN", "NOASSERTION", "NONE"):
        return "UNKNOWN", "unknown_license"
    low = clean.lower()
    if any(tok in low for tok in COPYLEFT_LICENSES):
        return clean, "copyleft_review"
    if any(tok in low for tok in PERMISSIVE_LICENSES):
        return clean, "none"
    return clean, "review_required"


def detect_package_typosquat(ecosystem: str, package_name: str) -> tuple[bool, str | None]:
    eco = (ecosystem or "unknown").lower()
    name = (package_name or "").strip().lower()
    if not name or len(name) < 4:
        return False, None
    pool = POPULAR_PACKAGES.get(eco) or (POPULAR_PACKAGES["npm"] + POPULAR_PACKAGES["pypi"])
    if name in pool:
        return False, None
    for target in pool:
        if abs(len(name) - len(target)) > 1:
            continue
        ratio = SequenceMatcher(None, name, target).ratio()
        if ratio >= 0.82 or (sorted(name) == sorted(target) and len(name) >= 5):
            return True, target
    return False, None


def _version_in_range(version: str, start_inc: str | None, end_exc: str | None, end_inc: str | None) -> bool:
    try:
        v = Version(version)
    except InvalidVersion:
        return False
    try:
        if start_inc and v < Version(start_inc):
            return False
        if end_exc and v >= Version(end_exc):
            return False
        if end_inc and v > Version(end_inc):
            return False
    except InvalidVersion:
        return False
    return True


def match_component_vulnerabilities(name: str, version: str, cache_dir: Path) -> tuple[list[str], str | None, list[dict]]:
    low_name = (name or "").strip().lower()
    if not low_name or not version:
        return [], None, []

    found_ids: list[str] = []
    details: list[dict] = []
    highest_sev: str | None = None
    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

    def _bump(sev: str | None):
        nonlocal highest_sev
        if sev in sev_rank and (highest_sev is None or sev_rank[sev] > sev_rank[highest_sev]):
            highest_sev = sev

    osv_path = cache_dir / "osv_js_seed.json"
    if osv_path.exists():
        try:
            osv_data = json.loads(osv_path.read_text(encoding="utf-8"))
            entries = osv_data if isinstance(osv_data, list) else osv_data.get("advisories", [])
            for adv in entries:
                if not isinstance(adv, dict):
                    continue
                matched_fixed: str | None = None
                for aff in adv.get("affected") or []:
                    if not isinstance(aff, dict):
                        continue
                    pkg_name = str((aff.get("package") or {}).get("name") or "").strip().lower()
                    if pkg_name != low_name:
                        continue
                    for rng in aff.get("ranges") or []:
                        if not isinstance(rng, dict):
                            continue
                        intro, fixed, last_aff = "0.0.0", None, None
                        for ev in rng.get("events") or []:
                            if not isinstance(ev, dict):
                                continue
                            if "introduced" in ev:
                                intro = "0.0.0" if str(ev["introduced"]) == "0" else str(ev["introduced"])
                            if "fixed" in ev:
                                fixed = str(ev["fixed"])
                            if "last_affected" in ev:
                                last_aff = str(ev["last_affected"])
                        if (fixed or last_aff) and _version_in_range(version, intro, fixed, last_aff):
                            matched_fixed = fixed or last_aff
                            break
                    if matched_fixed:
                        break
                if matched_fixed:
                    aid = str(adv.get("id") or "")
                    if aid and aid not in found_ids:
                        found_ids.append(aid)
                        sev = str((adv.get("database_specific") or {}).get("severity") or adv.get("severity") or "High").capitalize()
                        _bump(sev)
                        details.append({"id": aid, "source": "osv_js_seed", "severity": sev, "fixed_in": matched_fixed})
        except Exception:
            pass

    cve_path = cache_dir / "cve_seed.json"
    if cve_path.exists():
        try:
            cves = json.loads(cve_path.read_text(encoding="utf-8"))
            if isinstance(cves, list):
                for c in cves:
                    if not isinstance(c, dict) or str(c.get("product") or "").strip().lower() != low_name:
                        continue
                    for cfg in c.get("configs") or []:
                        if _version_in_range(version, cfg.get("start_inc"), cfg.get("end_exc"), cfg.get("end_inc")):
                            cid = str(c.get("id") or "")
                            if cid and cid not in found_ids:
                                found_ids.append(cid)
                                cvss = float(c.get("cvss") or 6.0)
                                sev = "Critical" if cvss >= 9.0 else ("High" if cvss >= 7.0 else "Medium")
                                _bump(sev)
                                details.append({"id": cid, "source": "cve_seed", "severity": sev, "cvss": cvss})
                            break
        except Exception:
            pass

    return found_ids, highest_sev, details


def compute_component_risk_score(*, vuln_ids: list[str], vuln_severity: str | None, license_policy_risk: str, is_typosquat: bool, dependency_depth: str) -> float:
    score = 5.0
    if vuln_ids:
        sev_pts = {"Critical": 72.0, "High": 58.0, "Medium": 40.0, "Low": 22.0}.get(str(vuln_severity or "Medium"), 40.0)
        score = max(score, sev_pts + min(15.0, 4.0 * max(0, len(vuln_ids) - 1)))
    if is_typosquat:
        score = max(score, 78.0)
    if license_policy_risk == "copyleft_review":
        score += 12.0
    elif license_policy_risk in ("unknown_license", "review_required"):
        score += 6.0
    if dependency_depth == "transitive" and vuln_ids:
        score += 4.0
    return round(min(100.0, score), 1)


def parse_sbom_payload(payload: dict, *, cache_dir: Path) -> dict:
    if not isinstance(payload, dict):
        raise SbomParseError("SBOM payload must be a JSON object.")
    if payload.get("bomFormat") == "CycloneDX":
        return _parse_cyclonedx(payload, cache_dir=cache_dir)
    if payload.get("spdxVersion") or "packages" in payload:
        return _parse_spdx(payload, cache_dir=cache_dir)
    raise SbomParseError("Unsupported SBOM format. Provide CycloneDX JSON or SPDX JSON.")


def _parse_cyclonedx(payload: dict, *, cache_dir: Path) -> dict:
    meta = payload.get("metadata") or {}
    props = {str(p.get("name")): str(p.get("value")) for p in (meta.get("properties") or []) if isinstance(p, dict)}
    root_comp = meta.get("component") or {}
    root_ref = str(root_comp.get("bom-ref") or root_comp.get("purl") or "")
    doc_name = str(root_comp.get("name") or payload.get("serialNumber") or "cyclonedx-sbom").strip()[:160]
    spec_ver = str(payload.get("specVersion") or "1.5")

    deps_raw = payload.get("dependencies") or []
    transitive_avail = bool(deps_raw)
    direct_refs: set[str] = set()
    parent_by_ref: dict[str, str] = {}
    for entry in deps_raw:
        if not isinstance(entry, dict):
            continue
        parent = str(entry.get("ref") or "")
        for child in entry.get("dependsOn") or []:
            c_str = str(child)
            if parent == root_ref or not root_ref:
                direct_refs.add(c_str)
            if c_str not in parent_by_ref and parent:
                parent_by_ref[c_str] = parent

    raw_comps = payload.get("components") or []
    if not isinstance(raw_comps, list) or not raw_comps:
        raise SbomParseError("CycloneDX SBOM contains no components.")
    if len(raw_comps) > MAX_SBOM_COMPONENTS:
        raise SbomParseError(f"SBOM exceeds maximum supported component count ({MAX_SBOM_COMPONENTS}).")

    components: list[dict] = []
    for c in raw_comps:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()[:160]
        if not name:
            continue
        version = str(c.get("version") or "").strip()[:64]
        ref = str(c.get("bom-ref") or "")
        purl = str(c.get("purl") or ref or f"pkg:generic/{name}@{version}").strip()[:320]
        eco = _extract_ecosystem_from_purl(purl)

        if not transitive_avail:
            depth, parent_purl = "unknown", None
        elif ref in direct_refs or purl in direct_refs:
            depth, parent_purl = "direct", (root_ref or None)
        elif ref in parent_by_ref or purl in parent_by_ref:
            depth, parent_purl = "transitive", (parent_by_ref.get(ref) or parent_by_ref.get(purl))
        else:
            depth, parent_purl = "direct", (root_ref or None)

        lic_raw = ""
        for lic in c.get("licenses") or []:
            if isinstance(lic, dict):
                lobj = lic.get("license") or {}
                lic_raw = str(lobj.get("id") or lobj.get("name") or lic.get("expression") or "").strip()
                if lic_raw:
                    break
        lic_id, lic_risk = evaluate_license_policy(lic_raw)

        sha256_val: str | None = None
        for h in c.get("hashes") or []:
            if isinstance(h, dict) and str(h.get("alg") or "").upper().replace("-", "") == "SHA256":
                cand = str(h.get("content") or "").strip().lower()
                if len(cand) == 64 and re.match(r"^[0-9a-f]{64}$", cand):
                    sha256_val = cand
                    break

        is_typo, typo_target = detect_package_typosquat(eco, name)
        vuln_ids, vuln_sev, vuln_details = match_component_vulnerabilities(name, version, cache_dir)
        risk = compute_component_risk_score(vuln_ids=vuln_ids, vuln_severity=vuln_sev, license_policy_risk=lic_risk, is_typosquat=is_typo, dependency_depth=depth)
        supplier_name = str((c.get("supplier") or {}).get("name") or "").strip()

        components.append({
            "ecosystem": eco, "name": name, "version": version, "purl": purl,
            "dependency_depth": depth, "parent_purl": parent_purl,
            "license_id": lic_id, "license_policy_risk": lic_risk, "sha256": sha256_val,
            "is_typosquat_suspect": is_typo, "typosquat_target": typo_target,
            "vuln_ids": vuln_ids, "vuln_severity": vuln_sev, "risk_score": risk,
            "evidence": {"sbom_format": "cyclonedx", "supplier": supplier_name or None, "vulnerability_matches": vuln_details, "incomplete_transitive_data": not transitive_avail},
        })

    return {
        "name": doc_name, "sbom_format": "cyclonedx", "spec_version": spec_ver,
        "asset_fqdn_hint": props.get("drishti:asset_fqdn"), "vendor_name_hint": props.get("drishti:vendor_name"),
        "is_synthetic_fixture": props.get("drishti:synthetic_fixture", "").lower() == "true",
        "source_note": props.get("drishti:provenance", f"Uploaded CycloneDX {spec_ver} SBOM"),
        "transitive_graph_available": transitive_avail, "components": components,
    }


def _parse_spdx(payload: dict, *, cache_dir: Path) -> dict:
    doc_name = str(payload.get("name") or "spdx-sbom").strip()[:160]
    spec_ver = str(payload.get("spdxVersion") or "SPDX-2.3")
    pkgs = payload.get("packages") or []
    if not isinstance(pkgs, list) or not pkgs:
        raise SbomParseError("SPDX SBOM contains no packages.")
    if len(pkgs) > MAX_SBOM_COMPONENTS:
        raise SbomParseError(f"SBOM exceeds maximum supported component count ({MAX_SBOM_COMPONENTS}).")

    rels = payload.get("relationships") or []
    transitive_avail = bool(rels)
    parent_by_spdx: dict[str, str] = {}
    for rel in rels:
        if isinstance(rel, dict) and str(rel.get("relationshipType") or "").upper() == "DEPENDS_ON":
            parent_by_spdx[str(rel.get("relatedSpdxElement") or "")] = str(rel.get("spdxElementId") or "")

    components: list[dict] = []
    for p in pkgs:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "").strip()[:160]
        if not name:
            continue
        version = str(p.get("versionInfo") or "").strip()[:64]
        spdx_id = str(p.get("SPDXID") or "")
        purl = ""
        for ref in p.get("externalRefs") or []:
            if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                purl = str(ref.get("referenceLocator") or "")
                break
        purl = (purl or f"pkg:generic/{name}@{version}").strip()[:320]
        eco = _extract_ecosystem_from_purl(purl)
        parent = parent_by_spdx.get(spdx_id)
        depth = "unknown" if not transitive_avail else ("transitive" if parent and parent != "SPDXRef-DOCUMENT" else "direct")
        lic_id, lic_risk = evaluate_license_policy(p.get("licenseConcluded") or p.get("licenseDeclared"))
        sha256_val: str | None = None
        for chk in p.get("checksums") or []:
            if isinstance(chk, dict) and str(chk.get("algorithm") or "").upper() == "SHA256":
                cand = str(chk.get("checksumValue") or "").strip().lower()
                if len(cand) == 64 and re.match(r"^[0-9a-f]{64}$", cand):
                    sha256_val = cand
                    break
        is_typo, typo_target = detect_package_typosquat(eco, name)
        vuln_ids, vuln_sev, vuln_details = match_component_vulnerabilities(name, version, cache_dir)
        risk = compute_component_risk_score(vuln_ids=vuln_ids, vuln_severity=vuln_sev, license_policy_risk=lic_risk, is_typosquat=is_typo, dependency_depth=depth)
        components.append({
            "ecosystem": eco, "name": name, "version": version, "purl": purl,
            "dependency_depth": depth, "parent_purl": parent,
            "license_id": lic_id, "license_policy_risk": lic_risk, "sha256": sha256_val,
            "is_typosquat_suspect": is_typo, "typosquat_target": typo_target,
            "vuln_ids": vuln_ids, "vuln_severity": vuln_sev, "risk_score": risk,
            "evidence": {"sbom_format": "spdx", "vulnerability_matches": vuln_details, "incomplete_transitive_data": not transitive_avail},
        })

    return {
        "name": doc_name, "sbom_format": "spdx", "spec_version": spec_ver,
        "asset_fqdn_hint": None, "vendor_name_hint": None, "is_synthetic_fixture": False,
        "source_note": f"Uploaded SPDX {spec_ver} SBOM",
        "transitive_graph_available": transitive_avail, "components": components,
    }
