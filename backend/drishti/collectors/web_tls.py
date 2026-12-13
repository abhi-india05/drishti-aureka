import hashlib
import re
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.x509.oid import NameOID
from drishti.core.scope_guard import OutOfScopeError, ScopeGuard
from drishti.core.scoped_http import open_pinned_socket, scoped_request


def _attr(name: x509.Name, oid) -> str:
    attrs = name.get_attributes_for_oid(oid)
    return str(attrs[0].value) if attrs else ""


def inspect_tls_cert(fqdn: str, guard: ScopeGuard, port: int = 443) -> dict:
    """Performs a passive TLS handshake and parses the X.509 DER certificate (works on self-signed lab certs too)."""
    _, addresses = guard.require_url(
        "tls_handshake", f"https://{fqdn}:{port}/", technique="passive"
    )
    # Certificate inventory intentionally inspects the *presented* certificate,
    # including self-signed/expired lab certificates, so chain/hostname
    # verification is disabled here. This collector only reads certificate
    # metadata; all scope, DNS-pinning and peer-IP checks still apply below.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with open_pinned_socket(
            addresses[0], 3.0, guard, "tls_handshake", "passive",
            tls_context=ctx, server_hostname=fqdn,
        ) as ssock:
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
    except OutOfScopeError:
        raise
    except Exception:
        return {"present": False}


def probe_http(fqdn: str, guard: ScopeGuard, mode: str = "lab") -> dict:
    technique = "active_lab" if mode == "lab" else "passive"
    guard.require("http_get_probe", fqdn, technique=technique)

    urls = [f"https://{fqdn}", f"http://{fqdn}"]
    if fqdn.startswith("api.") and mode == "lab":
        urls = [f"http://{fqdn}:8001/v1/health", f"http://{fqdn}:8001/openapi.json"] + urls

    for url in urls:
        try:
            r = scoped_request(
                guard, "http_get_probe", url, technique=technique,
                headers={"User-Agent": "Drishti-EASM/1.0"}, timeout=4.0,
            )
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
        except OutOfScopeError:
            raise
        except Exception:
            continue

    return {"reachable": False}
