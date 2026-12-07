import re
from pathlib import Path
from urllib.parse import urlparse
import yaml


def load_vendor_kb(cache_dir: Path) -> list[dict]:
    path = cache_dir / "vendor_kb.yaml"
    if not path.exists():
        return []
    return yaml.safe_load(path.read_text(encoding="utf-8")).get("vendors", [])


def match_vendor(host_or_token: str, kb: list[dict]) -> dict:
    low = host_or_token.lower().strip().rstrip(".")
    for v in kb:
        if any(pat.lower() in low for pat in v.get("patterns", [])):
            return v
    return {
        "name": low.split(":")[0] or "Unknown Vendor",
        "patterns": [low],
        "category": "unclassified",
        "sensitivity": 3,
        "criticality": 3,
    }


def extract_third_parties_for_asset(asset: dict, kb: list[dict]) -> tuple[list[dict], list[dict]]:
    """Extracts external vendor dependencies & supply-chain hygiene issues from HTML scripts, CSP, DNS CNAME/MX/SPF."""
    deps: list[dict] = []
    hygiene: list[dict] = []
    fqdn = asset["fqdn"].lower()
    http = asset.get("http_meta") or {}
    headers = http.get("headers") or {}
    dns_records = asset.get("dns_records") or []

    # 1. Frontend <script src> tags + SRI integrity check
    for s in http.get("scripts") or []:
        src = s.get("src", "")
        host = urlparse(src).hostname or ""
        if host and host != fqdn:
            v = match_vendor(host, kb)
            has_sri = bool(s.get("integrity"))
            deps.append({
                "vendor": v, "kind": "script", "detail": src, "has_sri": has_sri, "confidence": 0.95,
                "evidence": {"source": "html_script", "script_src": src, "integrity": s.get("integrity")},
            })
            if not has_sri:
                hygiene.append({
                    "kind": "missing_sri",
                    "title": f"Third-party script from {v['name']} loaded without Subresource Integrity (SRI)",
                    "severity": "High" if any(k in fqdn for k in ("netbanking", "pay", "login", "kyc")) else "Medium",
                    "confidence": 0.95,
                    "remediation_action": f"Add integrity='sha384-...' and crossorigin='anonymous' to scripts from {v['name']} on {fqdn}",
                    "evidence": {"script_src": src, "asset": fqdn, "integrity": None},
                })

    # 2. Content-Security-Policy external origins
    csp = str(headers.get("content-security-policy", ""))
    for token in re.findall(r"https?://([a-zA-Z0-9.-]+)", csp):
        if token.lower() != fqdn:
            v = match_vendor(token, kb)
            deps.append({
                "vendor": v, "kind": "csp", "detail": token, "has_sri": None, "confidence": 0.85,
                "evidence": {"source": "http_csp", "csp_origin": token},
            })

    # 3. DNS CNAME, MX, SPF TXT records
    for rec in dns_records:
        rtype = rec["rtype"].upper()
        val = rec["value"].strip().strip('"')
        if "CNAME" in rtype:
            target = val.rstrip(".").lower()
            v = match_vendor(target, kb)
            deps.append({
                "vendor": v, "kind": "cname", "detail": target, "has_sri": None, "confidence": 0.95,
                "evidence": {"source": "dns_cname", "cname_target": target},
            })
            if not asset.get("ip") and ("unclaimed" in target or "vendor-pages" in target):
                hygiene.append({
                    "kind": "dangling_cname",
                    "title": f"Dangling CNAME on {fqdn} pointing to unclaimed host {target}",
                    "severity": "High",
                    "confidence": 0.92,
                    "remediation_action": f"Remove stale CNAME record for {fqdn} -> {target} from authoritative DNS",
                    "evidence": {"fqdn": fqdn, "cname_target": target, "resolved_ip": None},
                })
        elif "MX" in rtype:
            mx_host = val.split()[-1].rstrip(".").lower()
            v = match_vendor(mx_host, kb)
            deps.append({
                "vendor": v, "kind": "mx", "detail": mx_host, "has_sri": None, "confidence": 0.90,
                "evidence": {"source": "dns_mx", "mx": val},
            })
        elif "TXT" in rtype and "v=spf1" in val.lower():
            for inc in re.findall(r"include:([a-zA-Z0-9._-]+)", val):
                v = match_vendor(inc, kb)
                deps.append({
                    "vendor": v, "kind": "spf", "detail": inc, "has_sri": None, "confidence": 0.92,
                    "evidence": {"source": "dns_spf", "spf_record": val},
                })
            if "+all" in val.lower() or "?all" in val.lower():
                hygiene.append({
                    "kind": "permissive_spf",
                    "title": f"Permissive SPF policy ({'+all' if '+all' in val.lower() else '?all'}) enables brand email spoofing",
                    "severity": "High",
                    "confidence": 0.96,
                    "remediation_action": "Replace permissive +all/?all SPF qualifier with strict -all and enforce DMARC p=reject",
                    "evidence": {"spf_record": val, "fqdn": fqdn},
                })

    # 4. Near-expiry TLS certificate hygiene finding
    cert = asset.get("cert_info") or {}
    if cert.get("present") and cert.get("days_remaining") is not None and cert["days_remaining"] <= 30:
        hygiene.append({
            "kind": "cert_expiring",
            "title": f"TLS certificate on {fqdn} expires in {cert['days_remaining']} days (self-signed={cert.get('self_signed')})",
            "severity": "Medium",
            "confidence": 0.95,
            "remediation_action": f"Rotate TLS certificate on {fqdn} using automated ACME / internal bank PKI",
            "evidence": cert,
        })

    return deps, hygiene


def compute_vendor_risk(vendor: dict, affected_assets: list[dict], total_assets: int, has_missing_sri: bool, has_hygiene_gap: bool) -> float:
    sens = vendor.get("sensitivity", 3) / 5.0
    max_crit = max((a.get("criticality", 2) for a in affected_assets), default=2) / 5.0
    sri_exp = 1.0 if has_missing_sri else 0.1
    hyg = 0.9 if has_hygiene_gap else 0.1
    conc = len(affected_assets) / max(1, total_assets)
    score = 100.0 * (0.30 * sens + 0.25 * max_crit + 0.20 * sri_exp + 0.15 * hyg + 0.10 * conc)
    return round(min(100.0, score), 1)
