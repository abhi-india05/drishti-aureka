"""Scope-enforced HTTP/TCP transport.

All outbound target traffic must go through this module. The transport:

* authorizes the URL and every DNS answer against the signed scope manifest,
* pins the connection to an already-authorized address (no second resolution),
* verifies the actual connected peer before any request bytes are sent,
* derives the ``Host`` header exclusively from the authorized URL, and
* never follows redirects.

Callers may not supply ``Host``/``Transfer-Encoding`` headers, and header
names/values are validated against CRLF injection.
"""

import http.client
import ipaddress
import json
import re
import socket
import ssl
from urllib.parse import urlunsplit

import httpx

from drishti.core.scope_guard import ScopeGuard

_DEFAULT_PORTS = {"http": 80, "https": 443}
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
# Headers fully controlled by the transport; callers must not set them.
_FORBIDDEN_HEADERS = {"host", "transfer-encoding", "connection", "content-length"}


def _normalized_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _ascii_hostname(parsed) -> tuple[str, int, str]:
    """Derive the authoritative ASCII hostname, port and Host header from a URL.

    The Host header is generated only from the URL that the scope guard already
    authorized; nothing from caller-supplied headers can influence it.
    """
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise ValueError("only http and https URLs are supported by the scoped transport")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL has no hostname")
    try:
        ip = ipaddress.ip_address(hostname)
        ascii_host = ip.compressed
    except ValueError:
        ascii_host = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        if not ascii_host:
            raise ValueError("URL has an empty hostname")
    port = parsed.port
    if port is None:
        port = _DEFAULT_PORTS[scheme]
    if not 0 < port <= 65535:
        raise ValueError("URL port must be between 1 and 65535")
    host_header = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    if port != _DEFAULT_PORTS[scheme]:
        host_header = f"{host_header}:{port}"
    return ascii_host, port, host_header


def _validated_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Validate caller headers and reject transport-controlled headers."""
    validated: dict[str, str] = {}
    for raw_name, raw_value in (headers or {}).items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise ValueError("HTTP header names and values must be strings.")
        name = raw_name.strip()
        if not name or not _HEADER_NAME_RE.match(name):
            raise ValueError("HTTP header name is invalid.")
        if any(ch in raw_value for ch in "\r\n\0"):
            raise ValueError("HTTP header values must not contain line breaks.")
        if name.lower() in _FORBIDDEN_HEADERS:
            raise ValueError(
                f"The '{name}' header is managed by the scoped transport and cannot be supplied."
            )
        lowered = name.lower()
        if lowered in {existing.lower() for existing in validated}:
            raise ValueError(f"Duplicate HTTP header '{name}' is not allowed.")
        validated[name] = raw_value
    return validated


def open_pinned_socket(
    address_info: tuple[int, int, int, str, tuple],
    timeout: float,
    guard: ScopeGuard,
    action: str,
    technique: str,
    tls_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
) -> socket.socket:
    """Connect to one pre-authorized address and verify the connected peer."""
    family, socktype, protocol, _, sockaddr = address_info
    expected_peer = _normalized_ip(sockaddr[0])
    sock = socket.socket(family, socktype, protocol)
    try:
        sock.settimeout(timeout)
        sock.connect(sockaddr)
        connected_peer = _normalized_ip(sock.getpeername()[0])
        if connected_peer != expected_peer:
            guard.reject(
                action, connected_peer.compressed, technique,
                "connected peer did not match the authorized DNS address",
            )
        if tls_context is not None:
            sock = tls_context.wrap_socket(sock, server_hostname=server_hostname)
            connected_peer = _normalized_ip(sock.getpeername()[0])
            if connected_peer != expected_peer:
                guard.reject(
                    action, connected_peer.compressed, technique,
                    "TLS peer did not match the authorized DNS address",
                )
        return sock
    except Exception:
        sock.close()
        raise


def scoped_connect(
    guard: ScopeGuard,
    action: str,
    fqdn: str,
    port: int,
    technique: str = "active_lab",
    timeout: float = 2.0,
) -> socket.socket:
    """Scope-authorized TCP connection with DNS pinning and peer verification.

    Used for banner grabbing and other non-HTTP active probes so they enforce
    exactly the same rules as :func:`scoped_request`.
    """
    _, addresses = guard.require_url(
        action, f"http://{fqdn}:{port}/", technique=technique
    )
    if not addresses:
        guard.reject(action, fqdn, technique, "no authorized address available")
    return open_pinned_socket(addresses[0], timeout, guard, action, technique)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address_info, timeout, guard, action, technique):
        super().__init__(host, port, timeout=timeout)
        self._address_info = address_info
        self._guard = guard
        self._action = action
        self._technique = technique

    def connect(self):
        self.sock = open_pinned_socket(
            self._address_info, self.timeout, self._guard, self._action, self._technique
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self, host: str, port: int, address_info, timeout, guard, action, technique, context
    ):
        super().__init__(host, port, timeout=timeout, context=context)
        self._address_info = address_info
        self._guard = guard
        self._action = action
        self._technique = technique

    def connect(self):
        self.sock = open_pinned_socket(
            self._address_info,
            self.timeout,
            self._guard,
            self._action,
            self._technique,
            tls_context=self._context,
            server_hostname=self.host,
        )


def scoped_request(
    guard: ScopeGuard,
    action: str,
    url: str,
    technique: str = "passive",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body=None,
    timeout: float = 5.0,
    verify_tls: bool = True,
    max_response_bytes: int = 2_000_000,
) -> httpx.Response:
    if not verify_tls:
        raise ValueError("TLS certificate verification cannot be disabled by callers.")
    if not isinstance(method, str) or not _HEADER_NAME_RE.match(method.strip()):
        raise ValueError("Invalid HTTP method.")

    request_headers = _validated_headers(headers)
    parsed, addresses = guard.require_url(action, url, technique)
    hostname, port, host_header = _ascii_hostname(parsed)
    request_path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))

    tls_context = None
    if parsed.scheme.lower() == "https":
        tls_context = ssl.create_default_context()

    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
        request_headers["Content-Length"] = str(len(body))

    address_info = addresses[0]
    if parsed.scheme.lower() == "https":
        connection = _PinnedHTTPSConnection(
            hostname, port, address_info, timeout, guard, action, technique, tls_context
        )
    else:
        connection = _PinnedHTTPConnection(
            hostname, port, address_info, timeout, guard, action, technique
        )

    request = httpx.Request(method.upper(), url)
    try:
        connection.putrequest(method.upper(), request_path, skip_host=True)
        for name, value in request_headers.items():
            connection.putheader(name, value)
        connection.putheader("Host", host_header)
        connection.putheader("Connection", "close")
        connection.endheaders(body)
        response = connection.getresponse()
        content = response.read(max_response_bytes + 1)
        if len(content) > max_response_bytes:
            raise ValueError(f"HTTP response exceeded {max_response_bytes} bytes.")
        return httpx.Response(
            response.status,
            headers=response.getheaders(),
            content=content,
            request=request,
        )
    finally:
        connection.close()
