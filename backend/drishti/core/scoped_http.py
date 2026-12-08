import http.client
import ipaddress
import json
import socket
import ssl
from urllib.parse import urlunsplit

import httpx

from drishti.core.scope_guard import ScopeGuard


def _normalized_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def open_pinned_socket(
    address_info: tuple[int, int, int, str, tuple],
    timeout: float,
    guard: ScopeGuard,
    action: str,
    technique: str,
    tls_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
) -> socket.socket:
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
    parsed, addresses = guard.require_url(action, url, technique)
    scheme = parsed.scheme.lower()
    try:
        hostname = ipaddress.ip_address(parsed.hostname).compressed
    except ValueError:
        hostname = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    request_path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    host_header = f"[{hostname}]" if ":" in hostname else hostname
    if port != (443 if scheme == "https" else 80):
        host_header = f"{host_header}:{port}"

    request_headers = {"Host": host_header, "Connection": "close"}
    request_headers.update(headers or {})
    if any("\r" in key or "\n" in key or "\r" in value or "\n" in value
           for key, value in request_headers.items()):
        raise ValueError("HTTP header names and values must not contain line breaks.")
    if "host" in {key.lower() for key in request_headers if key != "Host"}:
        raise ValueError("The HTTP Host header is managed by the scoped transport.")

    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
        request_headers["Content-Length"] = str(len(body))

    tls_context = None
    if scheme == "https":
        tls_context = ssl.create_default_context()
        if not verify_tls:
            tls_context.check_hostname = False
            tls_context.verify_mode = ssl.CERT_NONE

    address_info = addresses[0]
    if scheme == "https":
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
            if name.lower() != "host":
                connection.putheader(name, value)
        connection.putheader("Host", host_header)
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
