import json
import re
from pathlib import Path
from typing import TYPE_CHECKING
from packaging.version import Version, InvalidVersion
from drishti.core.confidence import noisy_or_fuse
from drishti.engines.js_osv import fingerprint_js_libraries

if TYPE_CHECKING:
    from drishti.llm.gateway import LlmGateway


def _norm_ver(v: str | None) -> Version | None:
    """Normalises upstream versions like '8.9p1' -> '8.9.1' for packaging.Version comparison."""
    if not v:
        return None
    cleaned = re.sub(r"p(\d+)", r".\1", str(v).strip().lstrip("vV"))
    cleaned = re.split(r"[^0-9.]", cleaned)[0].strip(".")
    if not cleaned:
        return None
    try:
        return Version(cleaned)
    except InvalidVersion:
        return None


def compare_ubuntu_rev(installed_rev: str, fixed_rev: str) -> int:
    """Pure-Python Debian/Ubuntu revision comparator (e.g. '3ubuntu0.10' vs '3ubuntu0.6').
    Returns 1 if installed > fixed, 0 if equal, -1 if installed < fixed.
    """
    def tokenize(s: str):
        parts = re.findall(r"\d+|[a-zA-Z]+", str(s))
        return [(0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts]

    a, b = tokenize(installed_rev), tokenize(fixed_rev)
    for x, y in zip(a, b):
        if x != y:
            return 1 if x > y else -1
    if len(a) != len(b):
        return 1 if len(a) > len(b) else -1
    return 0


def classify_version_change(
    old_upstream: str | None,
    new_upstream: str | None,
    old_distro_rev: str | None = None,
    new_distro_rev: str | None = None,
    old_raw: str | None = None,
    new_raw: str | None = None,
) -> dict:
    """Classifies a technology version transition between consecutive scans (FR-3.5).

    Returns:
      {
        "changed": bool,
        "direction": "upgrade" | "downgrade" | "distro_patch_upgrade" |
                     "distro_patch_downgrade" | "changed" | "unchanged" | "insufficient_evidence",
        "old_normalized": str | None,
        "new_normalized": str | None,
      }
    """
    old_u = (old_upstream or old_raw or "").strip()
    new_u = (new_upstream or new_raw or "").strip()

    if not old_u or not new_u or old_u.lower() == "unknown" or new_u.lower() == "unknown":
        return {
            "changed": False,
            "direction": "insufficient_evidence",
            "old_normalized": None,
            "new_normalized": None,
        }

    old_v = _norm_ver(old_u)
    new_v = _norm_ver(new_u)

    if old_v is not None and new_v is not None:
        if new_v > old_v:
            return {"changed": True, "direction": "upgrade", "old_normalized": str(old_v), "new_normalized": str(new_v)}
        if new_v < old_v:
            return {"changed": True, "direction": "downgrade", "old_normalized": str(old_v), "new_normalized": str(new_v)}
        # Same upstream semantic version (e.g., 1.27 == 1.27.0) -> check distro package revision
        old_rev = (old_distro_rev or "").strip()
        new_rev = (new_distro_rev or "").strip()
        if old_rev and new_rev:
            cmp_rev = compare_ubuntu_rev(new_rev, old_rev)
            if cmp_rev > 0:
                return {
                    "changed": True,
                    "direction": "distro_patch_upgrade",
                    "old_normalized": f"{old_v}-{old_rev}",
                    "new_normalized": f"{new_v}-{new_rev}",
                }
            if cmp_rev < 0:
                return {
                    "changed": True,
                    "direction": "distro_patch_downgrade",
                    "old_normalized": f"{old_v}-{old_rev}",
                    "new_normalized": f"{new_v}-{new_rev}",
                }
        return {"changed": False, "direction": "unchanged", "old_normalized": str(old_v), "new_normalized": str(new_v)}

    # Non-semver / malformed version fallback (never crashes)
    if old_u.lower() == new_u.lower():
        return {"changed": False, "direction": "unchanged", "old_normalized": old_u, "new_normalized": new_u}
    return {"changed": True, "direction": "changed", "old_normalized": old_u, "new_normalized": new_u}


def parse_openssh_banner(banner: str) -> dict | None:
    """Parses SSH banners such as:
    'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10' or nmap 'OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 (Ubuntu Linux; protocol 2.0)'
    """
    m = re.search(r"OpenSSH[_\s]+([0-9]+\.[0-9]+(?:p\d+)?)(?:.*?Ubuntu[-\s]+([0-9a-zA-Z.+~]+))?", banner, re.IGNORECASE)
    if not m:
        return None
    upstream = m.group(1)
    ubuntu_rev = m.group(2)
    return {
        "vendor": "openbsd",
        "product": "openssh",
        "category": "ssh_server",
        "version": f"{upstream} Ubuntu-{ubuntu_rev}" if ubuntu_rev else upstream,
        "upstream_version": upstream,
        "distro": "ubuntu" if ubuntu_rev else None,
        "distro_pkg_rev": ubuntu_rev,
        "cpe": f"cpe:2.3:a:openbsd:openssh:{upstream}:*:*:*:*:*:*:*",
    }


def detect_technologies(asset: dict, js_signatures: list[dict] | None = None) -> list[dict]:
    """Extracts technologies with product, version, distro revision, CPE, evidence, and Noisy-OR confidence."""
    detected: dict[str, dict] = {}
    http = asset.get("http_meta") or {}
    headers = http.get("headers") or {}
    ports = asset.get("ports") or []
    scripts = http.get("scripts") or []

    def record(key: str, item: dict, family: str, weight: float, ev: dict):
        if key not in detected:
            detected[key] = {**item, "weights": {}, "evidence": []}
        detected[key]["weights"].setdefault(family, []).append(weight)
        detected[key]["evidence"].append(ev)

    # 1. HTTP Server header (Apache, Nginx, Uvicorn)
    server_hdr = str(headers.get("server", ""))
    if server_hdr:
        m_apache = re.search(r"Apache/([0-9.]+)", server_hdr, re.I)
        if m_apache:
            ver = m_apache.group(1)
            record(
                "apache:http_server",
                {
                    "vendor": "apache", "product": "http_server", "category": "web_server",
                    "version": ver, "upstream_version": ver, "distro": None, "distro_pkg_rev": None,
                    "cpe": f"cpe:2.3:a:apache:http_server:{ver}:*:*:*:*:*:*:*",
                    "source_url": None, "fingerprint_method": "http_header",
                },
                "http_header", 0.92, {"header": "Server", "value": server_hdr},
            )
        m_nginx = re.search(r"nginx/([0-9.]+)", server_hdr, re.I)
        if m_nginx:
            ver = m_nginx.group(1)
            record(
                "f5:nginx",
                {
                    "vendor": "f5", "product": "nginx", "category": "web_server",
                    "version": ver, "upstream_version": ver, "distro": None, "distro_pkg_rev": None,
                    "cpe": f"cpe:2.3:a:f5:nginx:{ver}:*:*:*:*:*:*:*",
                    "source_url": None, "fingerprint_method": "http_header",
                },
                "http_header", 0.92, {"header": "Server", "value": server_hdr},
            )
        if "uvicorn" in server_hdr.lower():
            record(
                "encode:uvicorn",
                {
                    "vendor": "encode", "product": "uvicorn", "category": "app_server",
                    "version": "0.34", "upstream_version": "0.34", "distro": None, "distro_pkg_rev": None,
                    "cpe": "cpe:2.3:a:encode:uvicorn:0.34:*:*:*:*:*:*:*",
                    "source_url": None, "fingerprint_method": "http_header",
                },
                "http_header", 0.85, {"header": "Server", "value": server_hdr},
            )

    # 2. Port banners (OpenSSH with Ubuntu backport parsing, Apache fallback)
    for p in ports:
        banner = str(p.get("banner", ""))
        if not banner:
            continue
        parsed_ssh = parse_openssh_banner(banner)
        if parsed_ssh:
            record(
                "openbsd:openssh",
                {**parsed_ssh, "source_url": None, "fingerprint_method": "ssh_banner"},
                "ssh_banner", 0.95, {"port": p["port"], "banner": banner},
            )
        m_ap = re.search(r"Apache httpd\s+([0-9.]+)", banner, re.I)
        if m_ap:
            ver = m_ap.group(1)
            record(
                "apache:http_server",
                {
                    "vendor": "apache", "product": "http_server", "category": "web_server",
                    "version": ver, "upstream_version": ver, "distro": None, "distro_pkg_rev": None,
                    "cpe": f"cpe:2.3:a:apache:http_server:{ver}:*:*:*:*:*:*:*",
                    "source_url": None, "fingerprint_method": "nmap_banner",
                },
                "nmap_banner", 0.90, {"port": p["port"], "banner": banner},
            )

    results = []
    for item in detected.values():
        item["confidence"] = noisy_or_fuse(item.pop("weights"))
        results.append(item)

    # 3. Frontend open-source JavaScript libraries (multi-library catalog or fallback)
    if js_signatures:
        results.extend(fingerprint_js_libraries(scripts, js_signatures))
    else:
        for s in scripts:
            src = str(s.get("src", ""))
            m_jq = re.search(r"jquery[-.]?([0-9]+\.[0-9]+\.[0-9]+)", src, re.I)
            if m_jq:
                ver = m_jq.group(1)
                results.append({
                    "vendor": "jquery", "product": "jquery", "npm_package": "jquery",
                    "category": "js_library", "version": ver, "upstream_version": ver,
                    "distro": None, "distro_pkg_rev": None,
                    "cpe": f"cpe:2.3:a:jquery:jquery:{ver}:*:*:*:*:*:*:*",
                    "source_url": src, "fingerprint_method": "url_pattern",
                    "confidence": 0.90, "evidence": [{"script_src": src}],
                })

    return results


def version_in_config_ranges(upstream_ver: str | None, configs: list[dict]) -> str:
    if not upstream_ver:
        return "unknown"
    v = _norm_ver(upstream_ver)
    if v is None:
        return "unknown"
    for c in configs:
        ok = True
        if c.get("start_inc"):
            sv = _norm_ver(c["start_inc"])
            if sv and v < sv:
                ok = False
        if c.get("end_inc"):
            ev = _norm_ver(c["end_inc"])
            if ev and v > ev:
                ok = False
        if c.get("end_exc"):
            ev = _norm_ver(c["end_exc"])
            if ev and v >= ev:
                ok = False
        if ok:
            return "yes"
    return "no"


PRECONDITION_RULES = [
    ("mod_proxy_uwsgi", "module"),
    ("mod_proxy", "module"),
    ("ngx_http_mp4_module", "module"),
    ("authorizedkeyscommand", "config"),
]


def judge_cve_applicability(
    tech: dict,
    cve: dict,
    tracker_data: dict,
    observed_modules: set[str],
    llm: "LlmGateway | None" = None,
) -> dict:
    """Deterministic Backport-Aware CVE Applicability Judge.
    Decision table decides the verdict; LLM only enhances precondition hints & two-sentence rationale.
    """
    in_range = version_in_config_ranges(tech.get("upstream_version"), cve.get("configs", []))

    # 1. Distro backport check (Ubuntu/Debian security tracker)
    backport_status = "not_applicable"
    backport_advisory = None
    prod = tech.get("product", "").lower()
    distro = (tech.get("distro") or "").lower()
    pkg_rev = tech.get("distro_pkg_rev")
    if distro and pkg_rev and prod in tracker_data and distro in tracker_data[prod]:
        entry = tracker_data[prod][distro].get(cve["id"])
        if entry:
            backport_advisory = entry.get("advisory")
            if compare_ubuntu_rev(pkg_rev, entry["fixed_rev"]) >= 0:
                backport_status = "fixed_in_distro"
            else:
                backport_status = "vulnerable_in_distro"
        else:
            backport_status = "unknown"

    # 2. Precondition extraction (rules first)
    desc_low = cve.get("description", "").lower()
    preconditions = []
    for kw, ptype in PRECONDITION_RULES:
        if kw in desc_low:
            status = "met" if kw in observed_modules else "not_met"
            preconditions.append({"type": ptype, "name": kw, "status": status})

    # 3. Reachability from CVSS Attack Vector
    vec = str(cve.get("vector", ""))
    if "AV:L" in vec:
        reachability = "local"
    elif "AV:A" in vec:
        reachability = "adjacent"
    else:
        reachability = "network"

    ver_conf = float(tech.get("confidence", 0.8))

    # 4. Deterministic Decision Table (first match wins)
    if backport_status == "fixed_in_distro":
        verdict, base_conf = "Not applicable", 0.92
        default_rationale = (
            f"{cve['id']} matches upstream {tech['product']} {tech.get('upstream_version')}, "
            f"but Ubuntu package revision {pkg_rev} includes the backported security fix ({backport_advisory})."
        )
    elif in_range == "no":
        verdict, base_conf = "Not applicable", 0.95
        default_rationale = (
            f"Detected version {tech.get('upstream_version')} of {tech['product']} falls outside "
            f"the affected CPE version range for {cve['id']}."
        )
    elif any(p["status"] == "not_met" for p in preconditions):
        unmet = [p["name"] for p in preconditions if p["status"] == "not_met"]
        verdict, base_conf = "Unlikely", 0.82
        default_rationale = (
            f"{cve['id']} requires non-default module/config ({', '.join(unmet)}) "
            f"which is not observed on this external service."
        )
    elif reachability in ("local", "adjacent"):
        verdict, base_conf = "Unlikely", 0.78
        default_rationale = (
            f"{cve['id']} has {reachability} CVSS attack vector ({vec}), making it unlikely "
            f"to be directly exploitable over the external internet attack surface."
        )
    elif in_range == "yes" and ver_conf >= 0.80:
        verdict, base_conf = "Applicable", 0.90
        kev_note = " Listed in CISA KEV (actively exploited)." if cve.get("kev") else ""
        default_rationale = (
            f"Detected {tech['product']} {tech.get('upstream_version')} is directly within the vulnerable "
            f"range for {cve['id']} on an internet-reachable asset.{kev_note}"
        )
    elif in_range == "yes":
        verdict, base_conf = "Likely", 0.65
        default_rationale = (
            f"{tech['product']} {tech.get('upstream_version')} is within range for {cve['id']}, "
            f"but version confidence ({ver_conf:.2f}) warrants verification."
        )
    else:
        verdict, base_conf = "Likely", 0.45
        default_rationale = f"Product {tech['product']} matched {cve['id']}, but version is unverified."

    final_conf = round(max(0.10, min(0.98, base_conf * max(0.6, ver_conf))), 3)

    rationale = default_rationale
    if llm is not None:
        resp, _ = llm.llm_json(
            system="Write a concise 2-sentence security analyst rationale citing the given verdict and signals. Return JSON {rationale}.",
            user=json.dumps({
                "cve": cve["id"], "product": tech["product"], "version": tech.get("version"),
                "verdict": verdict, "backport": backport_status, "advisory": backport_advisory,
                "preconditions": preconditions, "reachability": reachability,
            }),
            fallback={"rationale": default_rationale},
        )
        rationale = str(resp.get("rationale", default_rationale))

    return {
        "verdict": verdict,
        "confidence": final_conf,
        "rationale": rationale,
        "signals": {
            "version_in_range": in_range,
            "backport_status": backport_status,
            "backport_advisory": backport_advisory,
            "preconditions": preconditions,
            "reachability": reachability,
            "version_confidence": ver_conf,
        },
    }
