import logging
import ipaddress
import dns.query
import dns.resolver
import dns.zone
from drishti.core.scope_guard import ScopeGuard, OutOfScopeError
logger = logging.getLogger(__name__)
from drishti.core.scoped_http import scoped_request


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
    try:
        ipaddress.ip_address(dns_server)
    except ValueError:
        guard.reject(
            "dns_axfr_server", dns_server, "active_lab",
            "DNS server must be a literal IP address",
        )
    guard.require("dns_axfr_server", dns_server, technique="active_lab")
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
    except Exception as exc:
        logger.debug("Collector non-fatal error in %s: %s", __name__, type(exc).__name__)

    # 2. Mock CT log (crt.sh JSON format)
    ct_host = f"api.{domain}"
    try:
        r = scoped_request(
            guard, "mock_ct_fetch", f"http://{ct_host}:8001/mock/ct",
            technique="passive", timeout=4.0,
        )
        if r.status_code == 200:
            for entry in r.json():
                names = [n.strip().lower() for n in entry.get("name_value", "").splitlines() if n.strip()]
                for fqdn in names:
                    if fqdn.endswith(f".{domain}") or fqdn == domain:
                        if fqdn not in (domain, f"ns1.{domain}", f"vendor-cdn.{domain}"):
                            discovered.setdefault(fqdn, []).append({"source": "ct_log", "issuer": entry.get("issuer_name")})
                    else:
                        decoys.append({"fqdn": fqdn, "issuer": entry.get("issuer_name"), "source": "ct_log"})
    except OutOfScopeError:
        raise
    except Exception as exc:
        logger.debug("Collector non-fatal error in %s: %s", __name__, type(exc).__name__)

    results = [{"fqdn": k, "sources": v} for k, v in sorted(discovered.items())]
    return results, decoys


def discover_subdomains_passive_live(domain: str, guard: ScopeGuard) -> tuple[list[dict], list[dict]]:
    """Strictly passive subdomain discovery via crt.sh Certificate Transparency logs."""
    guard.require("ct_passive_lookup", domain, technique="passive")
    discovered: dict[str, list[dict]] = {domain: [{"source": "seed_domain"}]}
    try:
        r = scoped_request(
            guard, "ct_provider_fetch",
            f"https://crt.sh/?q=%25.{domain}&output=json",
            technique="passive", timeout=12.0,
            headers={"User-Agent": "Drishti-EASM/1.0"},
        )
        if r.status_code == 200:
            for row in r.json()[:150]:
                for name in str(row.get("name_value", "")).splitlines():
                    fqdn = name.strip().lower().lstrip("*.")
                    if fqdn.endswith(f".{domain}") or fqdn == domain:
                        discovered.setdefault(fqdn, []).append(
                            {"source": "crt.sh", "issuer": row.get("issuer_name", "")}
                        )
    except OutOfScopeError:
        raise
    except Exception as exc:
        logger.debug("Collector non-fatal error in %s: %s", __name__, type(exc).__name__)
    return [{"fqdn": k, "sources": v} for k, v in sorted(discovered.items())[:25]], []


def collect_dns_records(fqdn: str, guard: ScopeGuard, dns_server: str | None = None) -> tuple[str | None, list[dict]]:
    guard.require("dns_resolve", fqdn, technique="passive")
    resolver = _make_resolver(dns_server)
    for nameserver in resolver.nameservers:
        guard.require("dns_resolver_contact", str(nameserver), technique="passive")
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
        except Exception as exc:
            logger.debug("Collector skipped unreachable target in %s: %s", __name__, type(exc).__name__)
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

    if primary_ip is not None and dns_server is not None and not guard._target_in_scope(primary_ip):
        primary_ip = None
    return primary_ip, records
