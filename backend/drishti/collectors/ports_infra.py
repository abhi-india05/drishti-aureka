import logging
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
from drishti.core.scope_guard import OutOfScopeError, ScopeGuard
logger = logging.getLogger(__name__)
from drishti.core.scoped_http import scoped_connect, scoped_request


def _tcp_banner(fqdn: str, port: int, guard: ScopeGuard, technique: str = "active_lab") -> str:
    """Banner grab over a scope-pinned socket (DNS pinned, peer verified)."""
    try:
        with scoped_connect(guard, "port_banner_probe", fqdn, port, technique=technique) as s:
            s.settimeout(1.5)
            if port in (80, 8001, 8080):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = s.recv(256)
            return data.decode("utf-8", errors="ignore").strip().splitlines()[0] if data else ""
    except OutOfScopeError:
        raise
    except Exception:
        return ""


def scan_ports_lab(ip: str, fqdn: str, guard: ScopeGuard) -> list[dict]:
    """Scans common ports in Lab Mode using nmap -sV (or pure-Python TCP banner grabber fallback)."""
    guard.require("port_service_scan", ip, technique="active_lab")
    guard.require("port_service_scan_host", fqdn, technique="active_lab")
    ports_found: list[dict] = []

    # Only scan the authorized address when the hostname still resolves to it.
    _, addresses = guard.require_url(
        "port_service_scan_pin", f"http://{fqdn}:80/", technique="active_lab"
    )
    pinned_ips = {address[4][0] for address in addresses}
    if ip not in pinned_ips:
        guard.reject(
            "port_service_scan", ip, "active_lab",
            "target address is not an authorized DNS result for the scoped hostname",
        )

    nmap_bin = shutil.which("nmap")
    if nmap_bin:
        try:
            proc = subprocess.run(
                [nmap_bin, "-sV", "-Pn", "-n", "-p", "22,80,443,8001", "-oX", "-", ip],
                capture_output=True, text=True, timeout=20, check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                root = ET.fromstring(proc.stdout)
                for p in root.findall(".//port"):
                    state = p.find("state")
                    if state is not None and state.attrib.get("state") == "open":
                        svc = p.find("service")
                        prod = svc.attrib.get("product", "") if svc is not None else ""
                        ver = svc.attrib.get("version", "") if svc is not None else ""
                        extra = svc.attrib.get("extrainfo", "") if svc is not None else ""
                        banner = " ".join(x for x in [prod, ver, extra] if x).strip()
                        ports_found.append({
                            "port": int(p.attrib["portid"]),
                            "proto": p.attrib.get("protocol", "tcp"),
                            "service": svc.attrib.get("name", "unknown") if svc is not None else "unknown",
                            "banner": banner,
                        })
                guard._log("port_service_scan_nmap", ip, "active_lab", True, "nmap completed")
                if ports_found:
                    return ports_found
            else:
                guard._log(
                    "port_service_scan_nmap", ip, "active_lab", True,
                    f"nmap exit={proc.returncode}; using pinned fallback",
                )
        except Exception as exc:
            guard._log(
                "port_service_scan_nmap", ip, "active_lab", True,
                f"nmap unavailable in container ({type(exc).__name__}); using pinned fallback",
            )

    # Pure-Python TCP banner fallback over pinned, peer-verified sockets
    for port, svc in [(22, "ssh"), (80, "http"), (443, "https"), (8001, "http-api")]:
        try:
            with scoped_connect(
                guard, "port_banner_probe", fqdn, port, technique="active_lab", timeout=1.0
            ):
                banner = _tcp_banner(fqdn, port, guard) if port != 443 else "TLS/HTTPS"
                ports_found.append({"port": port, "proto": "tcp", "service": svc, "banner": banner})
        except OutOfScopeError:
            raise
        except Exception as exc:
            logger.debug("Collector skipped unreachable target in %s: %s", __name__, type(exc).__name__)
            continue
    return ports_found


def collect_infra_passive(ip: str | None, fqdn: str, dns_records: list[dict], headers: dict, guard: ScopeGuard, mode: str) -> tuple[dict, list[dict]]:
    """Maps ASN, cloud provider, CDN/WAF, DNS provider, and passive ports via Shodan InternetDB in passive_live mode."""
    infra = {
        "asn": "AS64512" if mode == "lab" else "unknown",
        "as_org": "DemoBank-AS-IN" if mode == "lab" else "unknown",
        "cloud": "none",
        "cdn_waf": "none",
        "dns_provider": "CoreDNS (Self-Hosted)" if mode == "lab" else "unknown",
    }
    passive_ports: list[dict] = []

    # Cloud / CDN detection from CNAMEs and HTTP headers
    cnames = [r["value"].lower() for r in dns_records if "CNAME" in r["rtype"]]
    for c in cnames:
        if "amazonaws.com" in c or "s3." in c:
            infra["cloud"] = "AWS S3"
        elif "azurewebsites.net" in c or "windows.net" in c:
            infra["cloud"] = "Microsoft Azure"
        elif "cloudfront.net" in c:
            infra["cdn_waf"] = "AWS CloudFront"
        elif "cloudflare" in c:
            infra["cdn_waf"] = "Cloudflare"

    hdr_keys = {k.lower(): v.lower() for k, v in headers.items()}
    if "cf-ray" in hdr_keys:
        infra["cdn_waf"] = "Cloudflare"
    elif "x-amz-cf-id" in hdr_keys:
        infra["cdn_waf"] = "AWS CloudFront"

    if mode == "passive_live" and ip:
        guard.require("internetdb_lookup", ip, technique="passive")
        try:
            r = scoped_request(
                guard, "internetdb_provider_fetch",
                f"https://internetdb.shodan.io/{ip}",
                technique="passive", timeout=5.0,
            )
            if r.status_code == 200:
                data = r.json()
                for p in data.get("ports", []):
                    passive_ports.append({"port": p, "proto": "tcp", "service": "internetdb", "banner": ""})
                infra["cpes"] = data.get("cpes", [])
                infra["tags"] = data.get("tags", [])
        except OutOfScopeError:
            raise
        except Exception:
            pass

    return infra, passive_ports
