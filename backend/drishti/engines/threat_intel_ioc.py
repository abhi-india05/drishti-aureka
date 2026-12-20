"""Strict IOC & CVE Normalization, Validation, Defanging & Sanitization Engine (v1.2 WP1).

Security invariants:
* Passive string processing only — NEVER contacts, resolves, or visits any IOC URL, IP, or domain.
* Rejects malformed values, arbitrary text, control characters, and credential-bearing URLs.
* Bounds and redacts raw metadata so secrets or oversized blobs are never persisted.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from drishti.engines.lookalike import normalize_domain_idn

SUPPORTED_IOC_TYPES = frozenset({"ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"})
SUPPORTED_SEVERITIES = frozenset({"Critical", "High", "Medium", "Low", "Info"})

_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_CVE_RE = re.compile(r"^CVE-(?:1999|20\d{2})-\d{4,7}$", re.IGNORECASE)
_SENSITIVE_META_KEYS = frozenset({"password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "cookie", "private_key", "credential"})

MAX_META_KEYS = 20
MAX_META_VALUE_LEN = 300


class IocValidationError(ValueError):
    """Raised when an indicator or CVE fails strict format/safety validation."""


def _reject_control_chars(val: str) -> str:
    cleaned = str(val or "").strip()
    if not cleaned:
        raise IocValidationError("Indicator value must not be empty.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise IocValidationError("Indicator contains disallowed control characters.")
    return cleaned


def normalize_ipv4(value: str) -> str:
    raw = _reject_control_chars(value)
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise IocValidationError(f"Invalid IPv4 address: {raw!r}") from exc
    return str(addr)


def normalize_ipv6(value: str) -> str:
    raw = _reject_control_chars(value).strip("[]")
    if "%" in raw:
        raise IocValidationError("IPv6 zone identifiers are not permitted in IOCs.")
    try:
        addr = ipaddress.IPv6Address(raw)
    except ValueError as exc:
        raise IocValidationError(f"Invalid IPv6 address: {raw!r}") from exc
    return addr.compressed


def normalize_domain(value: str) -> str:
    raw = _reject_control_chars(value)
    # Reject bare IPv4/IPv6 addresses passed as domains.
    # Raise in the else-branch because IocValidationError subclasses ValueError.
    try:
        ipaddress.ip_address(raw.strip("[]"))
    except ValueError:
        pass
    else:
        raise IocValidationError(f"IP address {raw!r} is not a valid domain indicator.")
    norm = normalize_domain_idn(raw)
    if norm is None:
        raise IocValidationError(f"Invalid or unsafe domain indicator: {raw!r}")
    ascii_dom = norm["ascii"]
    if "." not in ascii_dom:
        raise IocValidationError(f"Domain indicator must include a dot/TLD label: {raw!r}")
    return ascii_dom


def normalize_hash(indicator_type: str, value: str) -> str:
    itype = indicator_type.strip().lower()
    expected_len = _HASH_LENGTHS.get(itype)
    if expected_len is None:
        raise IocValidationError(f"Unsupported hash algorithm: {indicator_type!r}")
    raw = _reject_control_chars(value)
    if len(raw) != expected_len or not _HEX_RE.match(raw):
        raise IocValidationError(f"Invalid {itype} hash (expected {expected_len} hex chars).")
    return raw.lower()


def canonicalize_url(value: str) -> str:
    """Canonicalizes an HTTP/HTTPS URL purely syntactically without any network I/O.

    * Only http/https schemes accepted.
    * Rejects embedded credentials (userinfo@host) to avoid credential handling.
    * Normalizes scheme/hostname (IDN-safe), strips default ports (80/443), strips fragment.
    """
    raw = _reject_control_chars(value)
    if len(raw) > 512:
        raise IocValidationError("URL indicator exceeds maximum length (512 chars).")
    if any(ch.isspace() for ch in raw):
        raise IocValidationError("URL indicator must not contain whitespace.")

    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise IocValidationError(f"Only http/https URL indicators are supported (got {scheme!r}).")
    if parsed.username is not None or parsed.password is not None:
        raise IocValidationError("URLs containing embedded credentials are rejected.")
    if not parsed.hostname:
        raise IocValidationError("URL indicator is missing a valid hostname.")

    # Normalize hostname (IP literal or IDN domain)
    host_raw = parsed.hostname
    host_norm: str
    try:
        ip_obj = ipaddress.ip_address(host_raw)
        host_norm = f"[{ip_obj.compressed}]" if ip_obj.version == 6 else str(ip_obj)
    except ValueError:
        dom = normalize_domain_idn(host_raw)
        if dom is None or "." not in dom["ascii"]:
            raise IocValidationError(f"URL contains invalid hostname: {host_raw!r}")
        host_norm = dom["ascii"]

    try:
        port = parsed.port
    except ValueError as exc:
        raise IocValidationError("URL contains invalid port.") from exc

    if port is not None and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = host_norm
    elif port is not None:
        netloc = f"{host_norm}:{port}"
    else:
        netloc = host_norm

    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


_DEFANG_SCHEME_RE = re.compile(r"^hxxps(?=[:\[(])", re.IGNORECASE)
_DEFANG_SCHEME_RE_PLAIN = re.compile(r"^hxxp(?=[:\[(])", re.IGNORECASE)
_DEFANG_TOKENS = (
    ("[.]", "."),
    ("(.)", "."),
    ("{.}", "."),
    ("[:]", ":"),
)


def refang_indicator(value: str) -> str:
    """Reverses common display-safe defanging so feeds can be ingested safely.

    Only well-known textual obfuscations are reversed (``hxxp://``/``hxxps://``,
    ``[.]``/``(.)``/``{.}``, ``[:]``). Strict type-specific validation still runs
    afterwards, so a malformed or unsafe indicator remains rejected.
    """
    text = _reject_control_chars(value)
    text = _DEFANG_SCHEME_RE.sub("https", text)
    text = _DEFANG_SCHEME_RE_PLAIN.sub("http", text)
    for token, replacement in _DEFANG_TOKENS:
        text = text.replace(token, replacement)
    return text


def normalize_indicator(indicator_type: str, value: str) -> tuple[str, str]:
    """Validates and normalizes an indicator; returns (normalized_type, normalized_value).

    Defanged values (e.g. ``kyc-partner[.]demobank[.]test`` or
    ``hxxps://legacy[.]demobank[.]test/admin``) are refanged before strict
    validation so ingested threat-intel feeds normalize correctly.
    """
    itype = str(indicator_type or "").strip().lower()
    if itype not in SUPPORTED_IOC_TYPES:
        raise IocValidationError(f"Unsupported indicator_type {indicator_type!r}. Supported: {sorted(SUPPORTED_IOC_TYPES)}")
    refanged = refang_indicator(value)
    if itype == "ipv4":
        return "ipv4", normalize_ipv4(refanged)
    if itype == "ipv6":
        return "ipv6", normalize_ipv6(refanged)
    if itype == "domain":
        return "domain", normalize_domain(refanged)
    if itype == "url":
        return "url", canonicalize_url(refanged)
    return itype, normalize_hash(itype, refanged)


def normalize_cve_id(value: str) -> str:
    raw = _reject_control_chars(value).upper()
    if not _CVE_RE.match(raw):
        raise IocValidationError(f"Invalid CVE identifier: {value!r}")
    return raw


def defang_indicator(indicator_type: str, normalized_value: str) -> str:
    """Returns a defanged, non-clickable display representation of an IOC for UI/logs."""
    itype = (indicator_type or "").lower()
    val = str(normalized_value or "")
    if itype == "url":
        return val.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")
    if itype in ("domain", "ipv4"):
        return val.replace(".", "[.]")
    return val


def sanitize_metadata(raw: dict | None) -> dict:
    """Bounds and sanitizes source metadata, stripping sensitive keys and oversized strings."""
    if not isinstance(raw, dict):
        return {}
    cleaned: dict = {}
    for idx, (k, v) in enumerate(raw.items()):
        if idx >= MAX_META_KEYS:
            break
        key = str(k).strip()[:64]
        if not key:
            continue
        if any(sk in key.lower() for sk in _SENSITIVE_META_KEYS):
            cleaned[key] = "<redacted>"
            continue
        if isinstance(v, (bool, int, float)) or v is None:
            cleaned[key] = v
        elif isinstance(v, list):
            cleaned[key] = [str(item)[:100] for item in v[:10]]
        else:
            cleaned[key] = str(v).replace("\r", " ").replace("\n", " ")[:MAX_META_VALUE_LEN]
    return cleaned


def parse_optional_timestamp(raw: str | datetime | None) -> datetime | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
    text = str(raw).strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def normalize_source_confidence(raw) -> int | None:
    """Preserves source-supplied confidence (0..100) or returns None when unavailable (never fabricated)."""
    if raw is None or raw == "":
        return None
    try:
        val = int(round(float(raw)))
    except (TypeError, ValueError):
        return None
    return max(0, min(100, val))


def normalize_severity(raw: str | None) -> str | None:
    if not raw or not str(raw).strip():
        return None
    cap = str(raw).strip().capitalize()
    return cap if cap in SUPPORTED_SEVERITIES else None
