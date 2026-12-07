import json
import re
from pathlib import Path
from packaging.version import Version, InvalidVersion
from drishti.core.confidence import noisy_or_fuse
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from drishti.llm.gateway import LlmGateway


def _norm_ver(v: str) -> Version | None:
    """Normalises upstream versions like '8.9p1' -> '8.9.1' for packaging.Version comparison."""
    if not v:
        return None
    cleaned = re.sub(r"p(\d+)", r".\1", v.strip())
    cleaned = re.split(r"[^0-9.]", cleaned)[0].strip(".")
    try:
        return Version(cleaned)
    except InvalidVersion:
        return None


def compare_ubuntu_rev(installed_rev: str, fixed_rev: str) -> int:
    """Pure-Python Debian/Ubuntu revision comparator (e.g. '3ubuntu0.10' vs '3ubuntu0.6').
    Returns 1 if installed > fixed, 0 if equal, -1 if installed < fixed.
    """
    def tokenize(s: str):
        parts = re.findall(r"\d+|[a-zA-Z]+", s)
        return [(0, int(p)) if p.isdigit() else (1, p) for p in parts]

    a, b = tokenize(installed_rev), tokenize(fixed_rev)
    for x, y in zip(a, b):
        if x != y:
            return 1 if x > y else -1
    if len(a) != len(b):
        return 1 if len(a) > len(b) else -1
    return 0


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


def detect_technologies(asset: dict) -> list[dict]:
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
            record("openbsd:openssh", parsed_ssh, "ssh_banner", 0.95, {"port": p["port"], "banner": banner})
        m_ap = re.search(r"Apache httpd\s+([0-9.]+)", banner, re.I)
        if m_ap:
            ver = m_ap.group(1)
            record(
                "apache:http_server",
                {
                    "vendor": "apache", "product": "http_server", "category": "web_server",
                    "version": ver, "upstream_version": ver, "distro": None, "distro_pkg_rev": None,
                    "cpe": f"cpe:2.3:a:apache:http_server:{ver}:*:*:*:*:*:*:*",
                },
                "nmap_banner", 0.90, {"port": p["port"], "banner": banner},
            )

    # 3. Frontend open-source JavaScript libraries (jQuery)
    for s in scripts:
        src = str(s.get("src", ""))
        m_jq = re.search(r"jquery[-.]?([0-9]+\.[0-9]+\.[0-9]+)", src, re.I)
        if m_jq:
            ver = m_jq.group(1)
            record(
                "jquery:jquery",
                {
                    "vendor": "jquery", "product": "jquery", "category": "js_library",
                    "version": ver, "upstream_version": ver, "distro": None, "distro_pkg_rev": None,
                    "cpe": f"cpe:2.3:a:jquery:jquery:{ver}:*:*:*:*:*:*:*",
                },
                "html_script", 0.90, {"script_src": src},
            )

    results = []
    for item in detected.values():
        item["confidence"] = noisy_or_fuse(item.pop("weights"))
        results.append(item)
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
