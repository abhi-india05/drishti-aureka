"""Approved Threat Intelligence Source Adapters & Safe Feed Transport (v1.2 WP2).

Governance & Security Invariants:
* Only explicitly approved, hardcoded public defensive sources are allowed for live fetch:
  - CISA KEV catalog (https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)
  - abuse.ch ThreatFox public recent IOC API (https://threatfox-api.abuse.ch/api/v1/)
* Live fetches are OFF by default (``DRISHTI_TI_LIVE_ENABLED=false``) and require explicit
  admin enablement so offline-first mode never leaks outbound traffic.
* Safe HTTPS transport enforces:
  - HTTPS-only scheme
  - Exact URL allowlist (feeds can NEVER specify arbitrary fetch URLs)
  - DNS resolution check blocking private/loopback/link-local/reserved/metadata IPs (SSRF protection)
  - Strict TLS verification (never disabled)
  - Redirect denial (3xx rejected; never follows untrusted redirects)
  - Bounded response size (``max_response_bytes``) and timeout
  - Per-source conservative rate limiting
* NEVER visits, resolves, or probes any IOC URL, domain, or IP inside feed records.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from drishti.core.config import Settings

CISA_KEV_LIVE_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
THREATFOX_PUBLIC_URL = "https://threatfox-api.abuse.ch/api/v1/"

APPROVED_FEED_URLS: frozenset[str] = frozenset({CISA_KEV_LIVE_URL, THREATFOX_PUBLIC_URL})

_LAST_LIVE_CALL_MONOTONIC: dict[str, float] = {}
_MIN_LIVE_CALL_INTERVAL_SEC = 5.0


class FeedTransportError(RuntimeError):
    """Raised when a threat feed violates transport, schema, size, redirect, or SSRF rules."""


@dataclass
class AdapterFetchResult:
    source_key: str
    kind: str  # "ioc" | "kev"
    is_synthetic_fixture: bool
    source_updated_at: datetime | None = None
    raw_records: list[dict] = field(default_factory=list)


def _is_public_routable_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def validate_approved_feed_url(url: str) -> tuple[str, int, str]:
    """Validates URL is strictly HTTPS and in APPROVED_FEED_URLS (never arbitrary destinations)."""
    clean = str(url or "").strip()
    if clean not in APPROVED_FEED_URLS:
        raise FeedTransportError(
            f"Destination '{clean}' is not in the approved threat-intelligence feed allowlist."
        )
    parsed = urlsplit(clean)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise FeedTransportError("Only HTTPS approved threat-intelligence feeds are permitted.")
    port = parsed.port or 443
    req_path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    return parsed.hostname, port, req_path


def _resolve_public_peer_ip(hostname: str, port: int) -> str:
    """Resolves hostname and verifies every returned IP is globally routable (SSRF/rebinding defense)."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FeedTransportError(f"DNS resolution failed for approved feed host '{hostname}': {exc}") from exc
    ips = []
    for _, _, _, _, sockaddr in infos:
        ip = str(sockaddr[0])
        if not _is_public_routable_ip(ip):
            raise FeedTransportError(f"Blocked non-public IP '{ip}' resolved for feed host '{hostname}'.")
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise FeedTransportError(f"No public IP addresses resolved for '{hostname}'.")
    return ips[0]


def safe_fetch_approved_feed_json(
    url: str,
    *,
    method: str = "GET",
    json_body: dict | None = None,
    timeout_sec: int = 10,
    max_response_bytes: int = 2_000_000,
    user_agent: str = "Drishti-EASM/1.2 (+defensive-ti-sync)",
    rate_limit_key: str | None = None,
) -> dict:
    """Fetches JSON from an approved HTTPS threat feed with pinned IP, TLS SNI, redirect denial, and size cap."""
    hostname, port, req_path = validate_approved_feed_url(url)

    rl_key = rate_limit_key or hostname
    now_m = time.monotonic()
    prev_m = _LAST_LIVE_CALL_MONOTONIC.get(rl_key)
    if prev_m is not None and (now_m - prev_m) < _MIN_LIVE_CALL_INTERVAL_SEC:
        raise FeedTransportError(f"Rate limit active for feed source '{rl_key}'; retry later.")
    _LAST_LIVE_CALL_MONOTONIC[rl_key] = now_m

    pinned_ip = _resolve_public_peer_ip(hostname, port)
    tls_ctx = ssl.create_default_context()

    body_bytes: bytes | None = None
    headers = {
        "Host": hostname,
        "User-Agent": user_agent,
        "Accept": "application/json",
        "Connection": "close",
    }
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body_bytes))

    # Connect directly to pinned public IP while preserving TLS SNI/hostname verification
    raw_sock = socket.create_connection((pinned_ip, port), timeout=float(timeout_sec))
    tls_sock = None
    conn = http.client.HTTPSConnection(hostname, port, timeout=float(timeout_sec), context=tls_ctx)
    try:
        tls_sock = tls_ctx.wrap_socket(raw_sock, server_hostname=hostname)
        conn.sock = tls_sock
        conn.putrequest(method.upper(), req_path, skip_host=True, skip_accept_encoding=False)
        for hk, hv in headers.items():
            conn.putheader(hk, hv)
        conn.endheaders(body_bytes)

        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise FeedTransportError(
                f"Rejected HTTP {resp.status} redirect from feed '{hostname}'; untrusted redirects are disabled."
            )
        if resp.status < 200 or resp.status >= 300:
            raise FeedTransportError(f"Feed '{hostname}' returned HTTP {resp.status}.")

        raw_bytes = resp.read(max_response_bytes + 1)
        if len(raw_bytes) > max_response_bytes:
            raise FeedTransportError(
                f"Feed '{hostname}' response exceeded max_response_bytes ({max_response_bytes} bytes)."
            )
        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise FeedTransportError(f"Malformed JSON payload from feed '{hostname}'.") from exc
        if not isinstance(payload, dict):
            raise FeedTransportError(f"Expected JSON object root from feed '{hostname}'.")
        return payload
    finally:
        try:
            conn.close()
        except Exception:
            pass
        if tls_sock is None:
            try:
                raw_sock.close()
            except Exception:
                pass


def parse_threatfox_records(payload: dict) -> list[dict]:
    """Normalizes ThreatFox API JSON records into Drishti's adapter intermediate structure."""
    if not isinstance(payload, dict):
        raise FeedTransportError("ThreatFox response must be a JSON object.")
    q_status = str(payload.get("query_status") or "")
    if q_status not in ("ok", "no_result"):
        raise FeedTransportError(f"ThreatFox query_status={q_status!r} rejected.")
    data = payload.get("data")
    if not isinstance(data, list):
        return []

    type_map = {
        "ip:port": "ipv4",
        "domain": "domain",
        "url": "url",
        "sha256_hash": "sha256",
        "sha1_hash": "sha1",
        "md5_hash": "md5",
    }
    records: list[dict] = []
    for item in data[:500]:
        if not isinstance(item, dict):
            continue
        tf_type = str(item.get("ioc_type") or "").strip().lower()
        mapped_type = type_map.get(tf_type)
        raw_ioc = str(item.get("ioc") or "").strip()
        if not mapped_type or not raw_ioc:
            continue
        if tf_type == "ip:port":
            # Strip :port safely without breaking IPv6 bracket notation
            if raw_ioc.startswith("[") and "]:" in raw_ioc:
                raw_ioc = raw_ioc.split("]:", 1)[0].lstrip("[")
                mapped_type = "ipv6"
            elif raw_ioc.count(":") == 1:
                raw_ioc = raw_ioc.split(":", 1)[0]
        tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        records.append({
            "source_record_id": str(item.get("id") or ""),
            "indicator_type": mapped_type,
            "value": raw_ioc,
            "threat_category": str(item.get("threat_type") or item.get("malware") or "malware_ioc"),
            "threat_tags": [str(t)[:48] for t in tags[:10]],
            "first_seen": item.get("first_seen"),
            "last_seen": item.get("last_seen") or item.get("first_seen"),
            "source_confidence": item.get("confidence_level"),
            "severity": "High" if (item.get("confidence_level") or 0) >= 75 else "Medium",
            "source_reference": str(item.get("reference") or f"https://threatfox.abuse.ch/ioc/{item.get('id', '')}"),
            "metadata": {
                "malware": item.get("malware"),
                "malware_printable": item.get("malware_printable"),
                "reporter": item.get("reporter"),
            },
        })
    return records


def parse_cisa_kev_records(payload: dict) -> tuple[datetime | None, list[dict]]:
    """Validates CISA KEV catalog schema and extracts raw KEV vulnerability dicts."""
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise FeedTransportError("CISA KEV payload missing required 'vulnerabilities' list.")
    rel_raw = payload.get("dateReleased")
    rel_dt: datetime | None = None
    if rel_raw:
        try:
            dt = datetime.fromisoformat(str(rel_raw).replace("Z", "+00:00"))
            rel_dt = dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            rel_dt = None
    return rel_dt, [v for v in payload["vulnerabilities"] if isinstance(v, dict)]


class ThreatFeedAdapter:
    source_key: str
    name: str
    adapter_type: str
    kind: str  # "ioc" | "kev"
    is_synthetic_fixture: bool
    source_url: str
    provenance_note: str

    def fetch(self, settings: Settings) -> AdapterFetchResult:
        raise NotImplementedError


class OfflineFixtureIocAdapter(ThreatFeedAdapter):
    source_key = "offline_fixture"
    name = "Drishti Curated Offline IOC Fixture (Synthetic)"
    adapter_type = "offline_fixture"
    kind = "ioc"
    is_synthetic_fixture = True
    source_url = "file://data/cache/threat_intel_fixture.json"
    provenance_note = (
        "Curated synthetic demonstration IOC dataset shipped offline in data/cache/threat_intel_fixture.json. "
        "Explicitly NOT live threat intelligence."
    )

    def fetch(self, settings: Settings) -> AdapterFetchResult:
        path = Path(settings.cache_dir) / "threat_intel_fixture.json"
        if not path.exists():
            raise FeedTransportError(f"Offline IOC fixture not found at {path}.")
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("indicators"), list):
            raise FeedTransportError("Offline IOC fixture missing 'indicators' list.")
        pub = payload.get("published_at")
        pub_dt = None
        if pub:
            try:
                pub_dt = datetime.fromisoformat(str(pub).replace("Z", "+00:00"))
            except ValueError:
                pub_dt = None
        return AdapterFetchResult(
            source_key=self.source_key,
            kind="ioc",
            is_synthetic_fixture=True,
            source_updated_at=pub_dt,
            raw_records=[r for r in payload["indicators"] if isinstance(r, dict)],
        )


class CisaKevOfflineFixtureAdapter(ThreatFeedAdapter):
    source_key = "cisa_kev_fixture"
    name = "CISA KEV Catalog — Curated Offline Snapshot (Synthetic Demo)"
    adapter_type = "cisa_kev"
    kind = "kev"
    is_synthetic_fixture = True
    source_url = "file://data/cache/cisa_kev_fixture.json"
    provenance_note = (
        "Offline CISA KEV catalog schema snapshot in data/cache/cisa_kev_fixture.json for deterministic "
        "offline operation and demo reproducibility."
    )

    def fetch(self, settings: Settings) -> AdapterFetchResult:
        path = Path(settings.cache_dir) / "cisa_kev_fixture.json"
        if not path.exists():
            raise FeedTransportError(f"Offline CISA KEV fixture not found at {path}.")
        payload = json.loads(path.read_text(encoding="utf-8"))
        rel_dt, vulns = parse_cisa_kev_records(payload)
        return AdapterFetchResult(
            source_key=self.source_key,
            kind="kev",
            is_synthetic_fixture=True,
            source_updated_at=rel_dt,
            raw_records=vulns,
        )


class CisaKevLiveAdapter(ThreatFeedAdapter):
    source_key = "cisa_kev_live"
    name = "CISA Known Exploited Vulnerabilities (Public Live Feed)"
    adapter_type = "cisa_kev"
    kind = "kev"
    is_synthetic_fixture = False
    source_url = CISA_KEV_LIVE_URL
    provenance_note = (
        "Official public U.S. CISA Known Exploited Vulnerabilities JSON catalog (public domain, "
        "no authentication required). Disabled unless DRISHTI_TI_LIVE_ENABLED=true."
    )

    def fetch(self, settings: Settings) -> AdapterFetchResult:
        if not settings.threat_intel_live_enabled:
            raise FeedTransportError(
                "Live external threat feeds are disabled (DRISHTI_TI_LIVE_ENABLED=false). "
                "Use offline fixtures or explicitly enable live feeds."
            )
        payload = safe_fetch_approved_feed_json(
            CISA_KEV_LIVE_URL,
            method="GET",
            timeout_sec=settings.threat_intel_timeout_sec,
            max_response_bytes=settings.threat_intel_max_response_bytes,
            user_agent=settings.user_agent,
            rate_limit_key=self.source_key,
        )
        rel_dt, vulns = parse_cisa_kev_records(payload)
        return AdapterFetchResult(
            source_key=self.source_key,
            kind="kev",
            is_synthetic_fixture=False,
            source_updated_at=rel_dt,
            raw_records=vulns,
        )


class ThreatFoxPublicAdapter(ThreatFeedAdapter):
    source_key = "threatfox_public"
    name = "abuse.ch ThreatFox Public IOC Feed (Community Live Feed)"
    adapter_type = "threatfox_public"
    kind = "ioc"
    is_synthetic_fixture = False
    source_url = THREATFOX_PUBLIC_URL
    provenance_note = (
        "Public abuse.ch ThreatFox structured community IOC feed (CC0 public data; passive JSON query "
        "for recent 1-day indicators). Disabled unless DRISHTI_TI_LIVE_ENABLED=true."
    )

    def fetch(self, settings: Settings) -> AdapterFetchResult:
        if not settings.threat_intel_live_enabled:
            raise FeedTransportError(
                "Live external threat feeds are disabled (DRISHTI_TI_LIVE_ENABLED=false). "
                "Use offline fixtures or explicitly enable live feeds."
            )
        payload = safe_fetch_approved_feed_json(
            THREATFOX_PUBLIC_URL,
            method="POST",
            json_body={"query": "get_iocs", "days": 1},
            timeout_sec=settings.threat_intel_timeout_sec,
            max_response_bytes=settings.threat_intel_max_response_bytes,
            user_agent=settings.user_agent,
            rate_limit_key=self.source_key,
        )
        records = parse_threatfox_records(payload)
        return AdapterFetchResult(
            source_key=self.source_key,
            kind="ioc",
            is_synthetic_fixture=False,
            source_updated_at=datetime.now(timezone.utc),
            raw_records=records,
        )


ADAPTER_REGISTRY: dict[str, ThreatFeedAdapter] = {
    "offline_fixture": OfflineFixtureIocAdapter(),
    "cisa_kev_fixture": CisaKevOfflineFixtureAdapter(),
    "cisa_kev_live": CisaKevLiveAdapter(),
    "threatfox_public": ThreatFoxPublicAdapter(),
}
