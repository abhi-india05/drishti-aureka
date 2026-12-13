"""Deterministic static JavaScript library fingerprinting & offline OSV matching (FR-4.7).

Security invariants:
* Never executes discovered JavaScript.
* Never performs network calls; operates strictly on passive HTML script tags,
  scope-checked static script headers/banners (<=16 KB), and SHA-256 hashes.
* Matches vulnerabilities strictly against offline OSV cache fixtures.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from packaging.version import InvalidVersion, Version
import yaml
from drishti.core.confidence import noisy_or_fuse

MAX_BANNER_SCAN_BYTES = 16_384
UNKNOWN_VERSION_CONFIDENCE_CAP = 0.45


def _parse_semver(ver: str | None) -> Version | None:
    if not ver:
        return None
    cleaned = str(ver).strip().lstrip("vV")
    if cleaned == "0":
        return Version("0.0.0")
    m = re.match(r"^(\d+\.\d+(?:\.\d+)?)", cleaned)
    if not m:
        return None
    try:
        return Version(m.group(1))
    except InvalidVersion:
        return None


def load_js_signatures(cache_dir: Path) -> list[dict]:
    path = cache_dir / "js_signatures.yaml"
    if not path.exists():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return list(data.get("libraries", []))


def load_osv_cache(cache_dir: Path) -> list[dict]:
    path = cache_dir / "osv_js_seed.json"
    if not path.exists():
        return []
    return list(json.loads(path.read_text(encoding="utf-8")))


def fingerprint_js_libraries(scripts: list[dict], signatures: list[dict]) -> list[dict]:
    """Detects JavaScript libraries from script metadata using SHA-256, static banner, and URL patterns.

    Each script dict may contain:
      - src (required str): URL from <script src="...">
      - resolved_url (optional str)
      - sha256 (optional str): hex digest computed on static bytes fetched within scope
      - banner_head (optional str): bounded static text slice (<= 16 KB) from in-scope fetch
    """
    found: dict[str, dict] = {}

    for script in scripts or []:
        src = str(script.get("resolved_url") or script.get("src") or "").strip()
        if not src:
            continue
        sha256 = str(script.get("sha256") or "").strip().lower()
        banner = str(script.get("banner_head") or "")[:MAX_BANNER_SCAN_BYTES]

        for sig in signatures:
            product = sig["product"]
            matched_methods: list[tuple[str, str | None, float, dict]] = []

            # 1. Exact SHA-256 hash match (highest precision: 0.98)
            sha_map = {str(k).lower(): str(v) for k, v in (sig.get("sha256_hashes") or {}).items()}
            if sha256 and sha256 in sha_map:
                ver = sha_map[sha256]
                matched_methods.append(
                    ("sha256_hash", ver, 0.98, {"method": "sha256_hash", "sha256": sha256, "script_src": src})
                )

            # 2. Static comment/banner regex match (bounded first 16 KB, weight 0.92)
            if banner:
                for pat in sig.get("banner_patterns") or []:
                    m = re.search(pat, banner, re.IGNORECASE)
                    if m and m.lastindex:
                        ver = m.group(1)
                        matched_methods.append(
                            (
                                "banner_regex",
                                ver,
                                0.92,
                                {
                                    "method": "banner_regex",
                                    "pattern": pat,
                                    "snippet": m.group(0)[:120],
                                    "script_src": src,
                                },
                            )
                        )
                        break

            # 3. URL/filename version regex match (passive URL-only safe for out-of-scope CDNs, weight 0.88)
            url_ver_matched = False
            for pat in sig.get("url_version_patterns") or []:
                m = re.search(pat, src, re.IGNORECASE)
                if m and m.lastindex:
                    ver = m.group(1)
                    url_ver_matched = True
                    matched_methods.append(
                        ("url_pattern", ver, 0.88, {"method": "url_pattern", "script_src": src, "version": ver})
                    )
                    break

            # 4. Versionless URL presence fallback (unknown version; capped confidence <= 0.45)
            if not matched_methods and not url_ver_matched:
                for pat in sig.get("url_presence_patterns") or []:
                    if re.search(pat, src, re.IGNORECASE):
                        matched_methods.append(
                            (
                                "url_presence_unverified",
                                None,
                                0.40,
                                {"method": "url_presence_unverified", "script_src": src, "version": None},
                            )
                        )
                        break

            if not matched_methods:
                continue

            # Priority for choosing primary version & method: sha256_hash > banner_regex > url_pattern > presence
            priority = {"sha256_hash": 3, "banner_regex": 2, "url_pattern": 1, "url_presence_unverified": 0}
            matched_methods.sort(key=lambda t: priority.get(t[0], 0), reverse=True)
            best_method, best_ver, _, _ = matched_methods[0]

            if product not in found:
                found[product] = {
                    "vendor": sig.get("vendor", product),
                    "product": product,
                    "npm_package": sig.get("npm_package", product),
                    "category": "js_library",
                    "version": best_ver,
                    "upstream_version": best_ver,
                    "distro": None,
                    "distro_pkg_rev": None,
                    "cpe": (
                        f"cpe:2.3:a:{sig.get('cpe_vendor', product)}:{sig.get('cpe_product', product)}:{best_ver}:*:*:*:*:*:*:*"
                        if best_ver
                        else f"cpe:2.3:a:{sig.get('cpe_vendor', product)}:{sig.get('cpe_product', product)}:*:*:*:*:*:*:*:*"
                    ),
                    "source_url": src,
                    "fingerprint_method": best_method,
                    "weights": {},
                    "evidence": [],
                    "_best_priority": priority.get(best_method, 0),
                }
            else:
                # Upgrade version/method if a stronger signal was seen on another script tag
                if priority.get(best_method, 0) > found[product]["_best_priority"] and best_ver:
                    found[product]["version"] = best_ver
                    found[product]["upstream_version"] = best_ver
                    found[product]["fingerprint_method"] = best_method
                    found[product]["source_url"] = src
                    found[product]["cpe"] = (
                        f"cpe:2.3:a:{sig.get('cpe_vendor', product)}:{sig.get('cpe_product', product)}:{best_ver}:*:*:*:*:*:*:*"
                    )
                    found[product]["_best_priority"] = priority.get(best_method, 0)

            for meth, _, wt, ev in matched_methods:
                found[product]["weights"].setdefault(meth, []).append(wt)
                found[product]["evidence"].append(ev)

    results: list[dict] = []
    for item in found.values():
        weights = item.pop("weights")
        item.pop("_best_priority", None)
        conf = noisy_or_fuse(weights)
        if not item["upstream_version"]:
            conf = min(UNKNOWN_VERSION_CONFIDENCE_CAP, conf)
        item["confidence"] = round(conf, 4)
        results.append(item)
    return results


def version_in_osv_ranges(version_str: str | None, ranges: list[dict]) -> tuple[bool, list[str]]:
    """Evaluates OSV SEMVER range events ([{introduced: X}, {fixed: Y}] or {last_affected: Z}).
    Returns (is_affected, human_readable_ranges).
    """
    v = _parse_semver(version_str)
    readable: list[str] = []
    affected = False

    for rng in ranges or []:
        if str(rng.get("type", "")).upper() != "SEMVER":
            continue
        events = rng.get("events") or []
        intro: Version | None = None
        intro_raw = "0"
        for ev in events:
            if "introduced" in ev:
                intro_raw = str(ev["introduced"])
                intro = _parse_semver(intro_raw) or Version("0.0.0")
            elif "fixed" in ev and intro is not None:
                fixed_raw = str(ev["fixed"])
                fixed_v = _parse_semver(fixed_raw)
                readable.append(f">={intro_raw}, <{fixed_raw}")
                if v is not None and fixed_v is not None and intro <= v < fixed_v:
                    affected = True
                intro = None
            elif "last_affected" in ev and intro is not None:
                last_raw = str(ev["last_affected"])
                last_v = _parse_semver(last_raw)
                readable.append(f">={intro_raw}, <={last_raw}")
                if v is not None and last_v is not None and intro <= v <= last_v:
                    affected = True
                intro = None
        if intro is not None:
            readable.append(f">={intro_raw}")
            if v is not None and v >= intro:
                affected = True

    return affected, readable


def match_osv_for_js_library(tech: dict, osv_records: list[dict]) -> list[dict]:
    """Matches a fingerprinted JS library against offline OSV advisories.

    * Known vulnerable version -> verdict='Applicable', confidence derived from fingerprint confidence.
    * Known patched version -> no actionable finding returned.
    * Unknown version (None) -> verdict='Likely', confidence capped at <= 0.45 with explicit 'version unverified' rationale.
    """
    pkg = str(tech.get("npm_package") or tech.get("product") or "").lower()
    if not pkg:
        return []

    version = tech.get("upstream_version") or tech.get("version")
    tech_conf = float(tech.get("confidence") or 0.4)
    source_url = tech.get("source_url") or ""
    fp_method = tech.get("fingerprint_method") or "url_pattern"

    matches: list[dict] = []
    for adv in osv_records:
        for aff in adv.get("affected") or []:
            pinfo = aff.get("package") or {}
            if str(pinfo.get("ecosystem", "")).lower() != "npm":
                continue
            if str(pinfo.get("name", "")).lower() != pkg:
                continue

            is_hit, range_strs = version_in_osv_ranges(version, aff.get("ranges") or [])
            db_spec = adv.get("database_specific") or {}
            severity = str(db_spec.get("severity") or "Medium")
            cvss = float(db_spec.get("cvss") or 6.0)
            aliases = list(adv.get("aliases") or [])
            cve_aliases = [a for a in aliases if str(a).upper().startswith("CVE-")]

            if version is None:
                # Unknown version: cap verdict at Likely and confidence <= 0.45
                capped_conf = round(min(UNKNOWN_VERSION_CONFIDENCE_CAP, max(0.25, tech_conf)), 3)
                matches.append({
                    "osv_id": adv["id"],
                    "aliases": aliases,
                    "cve_aliases": cve_aliases,
                    "summary": adv.get("summary", ""),
                    "severity": severity,
                    "cvss": cvss,
                    "affected_ranges": range_strs,
                    "verdict": "Likely",
                    "confidence": capped_conf,
                    "source_url": source_url,
                    "fingerprint_method": fp_method,
                    "rationale": (
                        f"Library {pkg} detected via {fp_method} without a verifiable version (version unverified). "
                        f"Advisory {adv['id']} affects {', '.join(range_strs) or 'multiple versions'}; confirm exact version manually."
                    ),
                })
            elif is_hit:
                conf = round(max(0.50, min(0.96, tech_conf)), 3)
                matches.append({
                    "osv_id": adv["id"],
                    "aliases": aliases,
                    "cve_aliases": cve_aliases,
                    "summary": adv.get("summary", ""),
                    "severity": severity,
                    "cvss": cvss,
                    "affected_ranges": range_strs,
                    "verdict": "Applicable",
                    "confidence": conf,
                    "source_url": source_url,
                    "fingerprint_method": fp_method,
                    "rationale": (
                        f"Detected {pkg} {version} via {fp_method} ({source_url}) falls within OSV {adv['id']} "
                        f"affected range ({', '.join(range_strs)}): {adv.get('summary', '')}"
                    ),
                })

    return matches
