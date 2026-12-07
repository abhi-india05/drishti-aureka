import socket
import httpx
import dns.query
import dns.resolver
import dns.zone
from drishti.core.scope_guard import ScopeGuard, OutOfScopeError


def _make_resolver(dns_server: str | None = None) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    if dns_server:
        r.nameservers = [dns_server]
    r.lifetime = 3.0
    r.timeout = 2.0
    return r


def discover_subdomains_lab(domain: str, guard: ScopeGuard, dns_server: str) -> tuple[list[dict], list[dict]]:
    """Discovers subdomains in Lab Mode via CoreDNS AXFR + Mock CT logs.
    Returns (in_scope_candidates, out_of_scope_decoys_for_attribution_bench).
    """
    guard.require("dns_axfr", domain, technique="active_lab")
    discovered: dict[str, list[dict]] = {}
    decoys: list[dict] = []

    # 1. Zone transfer from lab CoreDNS
    try:
        z = dns.zone.from_xfr(dns.query.xfr(dns_server, domain, timeout=3.0))
        for name, node in z.nodes.items():
            label = str(name)
            fqdn = domain if label == "@" else f"{label}.{domain}"
            fqdn = fqdn.rstrip(".").lower()
            if fqdn in (domain, f"ns1.{domain}", f"vendor-cdn.{domain}"):
                continue
            discovered.setdefault(fqdn, []).append({"source": "coredns_axfr", "label": label})
    except Exception:
        pass

    # 2. Mock CT log (crt.sh JSON format)
    ct_host = f"api.{domain}"
    try:
        guard.require("mock_ct_fetch", ct_host, technique="passive")
        with httpx.Client(timeout=4.0) as client:
            r = client.get(f"http://{ct_host}:8001/mock/ct")
            if r.status_code == 200:
                for entry in r.json():
                    names = [n.strip().lower() for n in entry.get("name_value", "").splitlines() if n.strip()]
                    for fqdn in names:
                        if fqdn.endswith(f".{domain}") or fqdn == domain:
                            if fqdn not in (domain, f"ns1.{domain}", f"vendor-cdn.{domain}"):
                                discovered.setdefault(fqdn, []).append({"source": "ct_log", "issuer": entry.get("issuer_name")})
                        else:
                            decoys.append({"fqdn": fqdn, "issuer": entry.get("issuer_name"), "source": "ct_log"})
    except Exception:
        pass

    results = [{"fqdn": k, "sources": v} for k, v in sorted(discovered.items())]
    return results, decoys


def discover_subdomains_passive_live(domain: str, guard: ScopeGuard) -> tuple[list[dict], list[dict]]:
    """Strictly passive subdomain discovery via crt.sh Certificate Transparency logs."""
    guard.require("ct_passive_lookup", domain, technique="passive")
    discovered: dict[str, list[dict]] = {domain: [{"source": "seed_domain"}]}
    try:
        with httpx.Client(timeout=12.0, headers={"User-Agent": "Drishti-EASM/1.0"}) as client:
            r = client.get(f"https://crt.sh/?q=%25.{domain}&output=json")
            if r.status_code == 200:
                for row in r.json()[:150]:
                    for name in str(row.get("name_value", "")).splitlines():
                        fqdn = name.strip().lower().lstrip("*.")
                        if fqdn.endswith(f".{domain}") or fqdn == domain:
                            discovered.setdefault(fqdn, []).append(
                                {"source": "crt.sh", "issuer": row.get("issuer_name", "")}
                            )
    except Exception:
        pass
    return [{"fqdn": k, "sources": v} for k, v in sorted(discovered.items())[:25]], []


def collect_dns_records(fqdn: str, guard: ScopeGuard, dns_server: str | None = None) -> tuple[str | None, list[dict]]:
    guard.require("dns_resolve", fqdn, technique="passive")
    resolver = _make_resolver(dns_server)
    records: list[dict] = []
    primary_ip: str | None = None

    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
        try:
            ans = resolver.resolve(fqdn, rtype)
            for rdata in ans:
                val = str(rdata).strip()
                records.append({"rtype": rtype, "value": val})
                if rtype == "A" and primary_ip is None:
                    primary_ip = val
        except Exception:
            continue

    # Also collect apex MX/TXT/NS on root domain so SPF/MX third parties are visible on www
    parts = fqdn.split(".")
    if len(parts) >= 3 and parts[0] == "www":
        apex = ".".join(parts[1:])
        for rtype in ("MX", "NS", "TXT"):
            try:
                ans = resolver.resolve(apex, rtype)
                for rdata in ans:
                    records.append({"rtype": f"APEX_{rtype}", "value": str(rdata).strip()})
            except Exception:
                continue

    if primary_ip is None:
        try:
            primary_ip = socket.gethostbyname(fqdn)
        except Exception:
            pass
    return primary_ip, records
