import hashlib
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.x509.oid import NameOID
import httpx
from drishti.core.scope_guard import ScopeGuard


def _attr(name: x509.Name, oid) -> str:
    attrs = name.get_attributes_for_oid(oid)
    return str(attrs[0].value) if attrs else ""


def inspect_tls_cert(fqdn: str, guard: ScopeGuard, port: int = 443) -> dict:
    """Performs a passive TLS handshake and parses the X.509 DER certificate (works on self-signed lab certs too)."""
    guard.require("tls_handshake", fqdn, technique="passive")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((fqdn, port), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=fqdn) as ssock:
                der = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                tls_version = ssock.version()
                if not der:
                    return {"present": False}

                cert = x509.load_der_x509_certificate(der)
                fingerprint = hashlib.sha256(der).hexdigest()
                try:
                    ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
                except x509.ExtensionNotFound:
                    sans = []

                not_after = cert.not_valid_after_utc
                days_remaining = (not_after - datetime.now(timezone.utc)).days
                return {
                    "present": True,
                    "tls_version": tls_version,
                    "cipher": cipher[0] if cipher else "",
                    "fingerprint": fingerprint,
                    "subject_cn": _attr(cert.subject, NameOID.COMMON_NAME) or fqdn,
                    "subject_org": _attr(cert.subject, NameOID.ORGANIZATION_NAME),
                    "issuer_org": _attr(cert.issuer, NameOID.ORGANIZATION_NAME),
                    "sans": sans,
                    "not_after": not_after.isoformat(),
                    "days_remaining": days_remaining,
                    "self_signed": cert.subject == cert.issuer,
                }
    except Exception:
        return {"present": False}


def probe_http(fqdn: str, guard: ScopeGuard, mode: str = "lab") -> dict:
    technique = "active_lab" if mode == "lab" else "passive"
    guard.require("http_get_probe", fqdn, technique=technique)

    urls = [f"https://{fqdn}", f"http://{fqdn}"]
    if fqdn.startswith("api.") and mode == "lab":
        urls = [f"http://{fqdn}:8001/v1/health", f"http://{fqdn}:8001/openapi.json"] + urls

    with httpx.Client(verify=False, follow_redirects=False, timeout=4.0, headers={"User-Agent": "Drishti-EASM/1.0"}) as client:
        for url in urls:
            try:
                guard.require_url("http_get_probe", url, technique=technique)
                r = client.get(url)
                headers = {k.lower(): v for k, v in r.headers.items()}
                body = r.text[:25000]
                soup = BeautifulSoup(body, "html.parser")
                title = soup.title.string.strip() if soup.title and soup.title.string else ""

                scripts = []
                for tag in soup.find_all("script"):
                    src = tag.get("src")
                    if src:
                        scripts.append({
                            "src": src,
                            "integrity": tag.get("integrity"),
                            "host": urlparse(src).netloc,
                        })

                links = [a.get("href") for a in soup.find_all("a") if a.get("href")]
                meta = {m.get("name", "").lower(): m.get("content", "") for m in soup.find_all("meta") if m.get("name")}
                js_urls = sorted(set(re.findall(r"https?://[a-zA-Z0-9._:-]+/[a-zA-Z0-9_./-]+", body)))

                return {
                    "reachable": True,
                    "url": str(r.url),
                    "status_code": r.status_code,
                    "title": title,
                    "headers": headers,
                    "scripts": scripts,
                    "links": links[:25],
                    "meta": meta,
                    "js_urls": js_urls[:40],
                    "body_snippet": body[:1500],
                    "body_hash": hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()[:16],
                }
            except Exception:
                continue

    return {"reachable": False}
