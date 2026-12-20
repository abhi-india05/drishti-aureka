"""SBOM Parsing, Dependency Graph, License Policy, Typosquatting & Offline Vuln Engine (Phase 3)."""

from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from pathlib import Path
from packaging.version import InvalidVersion, Version

MAX_SBOM_COMPONENTS = 500
MAX_SBOM_PAYLOAD_BYTES = 2_000_000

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


_OSV_ECOSYSTEM_ALIASES = {
    "npm": "npm",
    "pypi": "pypi",
    "maven": "maven",
    "nuget": "nuget",
    "cargo": "crates.io",
    "golang": "go",
    "rubygems": "rubygems",
}


def _safe_version(raw) -> Version | None:
    try:
        return Version(str(raw).strip())
    except InvalidVersion:
        return None


def _ecosystems_match(component_ecosystem: str, osv_ecosystem: str) -> bool:
    """Case-insensitive ecosystem comparison via purl/OSV aliases.

    Unknown/generic ecosystems never match: an un-versioned/un-identified package must not
    be attributed a vulnerability from another ecosystem by name collision alone.
    """
    c = (component_ecosystem or "").strip().lower()
    o = (osv_ecosystem or "").strip().lower()
    if not c or not o or c in {"unknown", "generic"} or o in {"unknown", "generic"}:
        return False
    return _OSV_ECOSYSTEM_ALIASES.get(c, c) == _OSV_ECOSYSTEM_ALIASES.get(o, o)


def _osv_range_affects(version: str, events: list) -> tuple[bool, str | None]:
    """Evaluates one OSV range event list.

    Supports multiple introduced/fixed (or last_affected) intervals inside a single range and
    open-ended ranges (introduced with no fixed/last_affected). Returns (affected, boundary).
    """
    v = _safe_version(version)
    if v is None:
        return False, None
    intro: Version | None = None
    for ev in events or []:
        if not isinstance(ev, dict):
            continue
        if "introduced" in ev:
            raw = str(ev["introduced"])
            intro = Version("0") if raw == "0" else _safe_version(raw)
        elif "fixed" in ev and intro is not None:
            fixed = _safe_version(ev["fixed"])
            if fixed is not None and intro <= v < fixed:
                return True, str(ev["fixed"])
            intro = None
        elif "last_affected" in ev and intro is not None:
            last = _safe_version(ev["last_affected"])
            if last is not None and intro <= v <= last:
                return True, str(ev["last_affected"])
            intro = None
    if intro is not None and v >= intro:
        return True, "unfixed"
    return False, None


def match_component_vulnerabilities(
    name: str, version: str, cache_dir: Path, *, ecosystem: str | None = None
) -> tuple[list[str], str | None, list[dict]]:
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
                    pkg = aff.get("package") or {}
                    pkg_name = str(pkg.get("name") or "").strip().lower()
                    if pkg_name != low_name:
                        continue
                    # Prevent false-positive attribution across package ecosystems
                    # (e.g. a PyPI package whose name collides with an npm library).
                    if ecosystem is not None and not _ecosystems_match(ecosystem, str(pkg.get("ecosystem") or "")):
                        continue
                    for rng in aff.get("ranges") or []:
                        if not isinstance(rng, dict):
                            continue
                        if str(rng.get("type") or "SEMVER").upper() not in ("SEMVER", "ECOSYSTEM"):
                            continue
                        affected, boundary = _osv_range_affects(version, rng.get("events") or [])
                        if affected:
                            matched_fixed = boundary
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

    # CVE seed entries carry no ecosystem; for products known to be JavaScript npm libraries,
    # only attribute them to npm components so a same-named package in another ecosystem is
    # not falsely flagged.
    _npm_only_products = {"jquery", "lodash", "bootstrap", "angular", "moment", "dompurify", "handlebars"}
    cve_seed_ecosystem_ok = not (
        low_name in _npm_only_products
        and ecosystem is not None
        and str(ecosystem).strip().lower() != "npm"
    )
    cve_path = cache_dir / "cve_seed.json"
    if cve_path.exists() and cve_seed_ecosystem_ok:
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
    try:
        serialized_size = len(json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise SbomParseError("SBOM payload could not be serialized for size validation.") from exc
    if serialized_size > MAX_SBOM_PAYLOAD_BYTES:
        raise SbomParseError(
            f"SBOM payload exceeds maximum supported size ({MAX_SBOM_PAYLOAD_BYTES} bytes)."
        )
    if payload.get("bomFormat") == "CycloneDX":
        return _parse_cyclonedx(payload, cache_dir=cache_dir)
    if payload.get("spdxVersion") or "packages" in payload:
        return _parse_spdx(payload, cache_dir=cache_dir)
    raise SbomParseError("Unsupported SBOM format. Provide CycloneDX JSON or SPDX JSON.")


def _parse_cyclonedx(payload: dict, *, cache_dir: Path) -> dict:
    meta = payload.get("metadata") or {}
    props = {str(p.get("name")): str(p.get("value")) for p in (meta.get("properties") or []) if isinstance(p, dict)}
    root_comp = meta.get("component") or {}
    root_ref = str(root_comp.get("bom-ref") or root_comp.get("purl") or "").strip()
    doc_name = str(root_comp.get("name") or payload.get("serialNumber") or "cyclonedx-sbom").strip()[:160]
    spec_ver = str(payload.get("specVersion") or "1.5")

    raw_comps = payload.get("components") or []
    if not isinstance(raw_comps, list) or not raw_comps:
        raise SbomParseError("CycloneDX SBOM contains no components.")
    if len(raw_comps) > MAX_SBOM_COMPONENTS:
        raise SbomParseError(f"SBOM exceeds maximum supported component count ({MAX_SBOM_COMPONENTS}).")

    # Pass 1: normalize identity and deduplicate components by purl (keep first occurrence).
    normalized: list[dict] = []
    ref_to_purl: dict[str, str] = {}
    seen_purls: set[str] = set()
    for c in raw_comps:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()[:160]
        if not name:
            continue
        version = str(c.get("version") or "").strip()[:64]
        ref = str(c.get("bom-ref") or "").strip()
        purl = str(c.get("purl") or ref or f"pkg:generic/{name}@{version}").strip()[:320]
        if purl in seen_purls:
            continue
        seen_purls.add(purl)
        if ref:
            ref_to_purl[ref] = purl
        ref_to_purl.setdefault(purl, purl)
        normalized.append({"raw": c, "name": name, "version": version, "ref": ref, "purl": purl})

    # Pass 2: resolve dependency graph (root -> direct -> transitive).
    deps_raw = payload.get("dependencies") or []
    transitive_avail = bool(deps_raw)
    edges: list[tuple[str, list[str]]] = []
    all_parents: set[str] = set()
    all_children: set[str] = set()
    for entry in deps_raw:
        if not isinstance(entry, dict):
            continue
        parent = str(entry.get("ref") or "").strip()
        children = [str(ch).strip() for ch in (entry.get("dependsOn") or []) if str(ch).strip()]
        if parent:
            all_parents.add(parent)
        all_children.update(children)
        edges.append((parent, children))

    if root_ref:
        root_refs = {root_ref}
    else:
        root_refs = {p for p in all_parents if p not in all_children}

    direct_refs: set[str] = set()
    direct_parent: dict[str, str] = {}
    parent_by_ref: dict[str, str] = {}
    for parent, children in edges:
        for ch in children:
            if parent in root_refs:
                direct_refs.add(ch)
                direct_parent.setdefault(ch, parent)
            elif parent and ch not in parent_by_ref and ch not in root_refs:
                parent_by_ref[ch] = ref_to_purl.get(parent, parent)

    components: list[dict] = []
    for item in normalized:
        c = item["raw"]
        name, version, ref, purl = item["name"], item["version"], item["ref"], item["purl"]
        eco = _extract_ecosystem_from_purl(purl)

        if not transitive_avail:
            depth, parent_purl = "unknown", None
        elif ref in root_refs or purl in root_refs:
            depth, parent_purl = "direct", None
        elif ref in direct_refs or purl in direct_refs:
            prow = direct_parent.get(ref) or direct_parent.get(purl) or root_ref
            depth, parent_purl = "direct", (ref_to_purl.get(prow, prow) if prow else None)
        elif ref in parent_by_ref or purl in parent_by_ref:
            depth, parent_purl = "transitive", (parent_by_ref.get(ref) or parent_by_ref.get(purl))
        else:
            # Dependency graph exists but does not mention this component: do not invent depth.
            depth, parent_purl = "unknown", None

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
        vuln_ids, vuln_sev, vuln_details = match_component_vulnerabilities(name, version, cache_dir, ecosystem=eco)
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

    # Pass 1: normalize identity and dedupe by purl (keep first occurrence).
    normalized: list[dict] = []
    spdx_to_purl: dict[str, str] = {}
    seen_purls: set[str] = set()
    for p in pkgs:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "").strip()[:160]
        if not name:
            continue
        version = str(p.get("versionInfo") or "").strip()[:64]
        spdx_id = str(p.get("SPDXID") or "").strip()
        purl = ""
        for ref in p.get("externalRefs") or []:
            if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                purl = str(ref.get("referenceLocator") or "")
                break
        purl = (purl or f"pkg:generic/{name}@{version}").strip()[:320]
        if purl in seen_purls:
            continue
        seen_purls.add(purl)
        if spdx_id:
            spdx_to_purl[spdx_id] = purl
        normalized.append({"raw": p, "name": name, "version": version, "spdx_id": spdx_id, "purl": purl})

    # Pass 2: SPDX relationship graph (documentDescribes / DESCRIBES / DEPENDS_ON).
    rels = payload.get("relationships") or []
    roots: set[str] = {str(x).strip() for x in (payload.get("documentDescribes") or []) if str(x).strip()}
    depends_pairs: list[tuple[str, str]] = []
    for rel in rels:
        if not isinstance(rel, dict):
            continue
        rtype = str(rel.get("relationshipType") or "").upper()
        a = str(rel.get("spdxElementId") or "").strip()
        b = str(rel.get("relatedSpdxElement") or "").strip()
        if rtype == "DEPENDS_ON" and a and b:
            depends_pairs.append((a, b))
        elif rtype == "DESCRIBES" and b:
            roots.add(b)
        elif rtype == "DESCRIBED_BY" and a:
            roots.add(a)
    transitive_avail = bool(depends_pairs)
    children_of: dict[str, list[str]] = {}
    all_children: set[str] = set()
    for a, b in depends_pairs:
        children_of.setdefault(a, []).append(b)
        all_children.add(b)
    if transitive_avail and not roots:
        parents = set(children_of)
        roots = {p for p in parents if p not in all_children} or parents
    direct_spdx: set[str] = set()
    direct_parent: dict[str, str] = {}
    for r in roots:
        for ch in children_of.get(r, []):
            direct_spdx.add(ch)
            direct_parent.setdefault(ch, r)
    parent_by_spdx: dict[str, str] = {}
    for a, b in depends_pairs:
        if b in direct_spdx or b in roots:
            continue
        parent_by_spdx.setdefault(b, a)

    components: list[dict] = []
    for item in normalized:
        p = item["raw"]
        name, version, spdx_id, purl = item["name"], item["version"], item["spdx_id"], item["purl"]
        eco = _extract_ecosystem_from_purl(purl)
        if not transitive_avail:
            depth, parent_purl = "unknown", None
        elif spdx_id in roots:
            depth, parent_purl = "direct", None
        elif spdx_id in direct_spdx:
            prow = direct_parent.get(spdx_id)
            depth, parent_purl = "direct", (spdx_to_purl.get(prow, prow) if prow else None)
        elif spdx_id in parent_by_spdx:
            prow = parent_by_spdx.get(spdx_id)
            depth, parent_purl = "transitive", (spdx_to_purl.get(prow, prow) if prow else None)
        else:
            depth, parent_purl = "unknown", None
        lic_id, lic_risk = evaluate_license_policy(p.get("licenseConcluded") or p.get("licenseDeclared"))
        sha256_val: str | None = None
        for chk in p.get("checksums") or []:
            if isinstance(chk, dict) and str(chk.get("algorithm") or "").upper() == "SHA256":
                cand = str(chk.get("checksumValue") or "").strip().lower()
                if len(cand) == 64 and re.match(r"^[0-9a-f]{64}$", cand):
                    sha256_val = cand
                    break
        is_typo, typo_target = detect_package_typosquat(eco, name)
        vuln_ids, vuln_sev, vuln_details = match_component_vulnerabilities(name, version, cache_dir, ecosystem=eco)
        risk = compute_component_risk_score(vuln_ids=vuln_ids, vuln_severity=vuln_sev, license_policy_risk=lic_risk, is_typosquat=is_typo, dependency_depth=depth)
        components.append({
            "ecosystem": eco, "name": name, "version": version, "purl": purl,
            "dependency_depth": depth, "parent_purl": parent_purl,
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
