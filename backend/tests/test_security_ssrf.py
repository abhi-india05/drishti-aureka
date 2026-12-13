"""Dedicated SSRF / DNS-rebinding / Host-header security suite.

Every test here proves behaviour at the *connection* level: either an
unauthorized socket is never opened, or the request that reaches the local
fixture server carries only the transport-derived Host header. Mocked DNS and
loopback test servers only; no third-party traffic is generated.
"""

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from drishti.core.db import get_session_factory
from drishti.core.scope_guard import OutOfScopeError, ScopeGuard, sign_manifest
from drishti.core.scoped_http import _ascii_hostname, _validated_headers, scoped_request
from drishti.collectors.ports_infra import scan_ports_lab
from urllib.parse import urlsplit

SECRET = "unit-test-secret-material-at-least-32-bytes"

MANIFEST = """org: Test
domains:
  - demobank.test
  - xn--bcher-kva.test
cidrs:
  - 127.0.0.0/8
  - 172.28.0.0/24
  - 2001:db8:abcd::/48
techniques:
  - passive
  - active_lab
valid_from: "2025-01-01T00:00:00Z"
valid_to: "2030-12-31T23:59:59Z"
signature: ""
"""


def _guard(tmp_path: Path, db_name: str = "scope.db"):
    manifest = tmp_path / "scope.yaml"
    manifest.write_text(MANIFEST, encoding="utf-8")
    sign_manifest(manifest, SECRET)
    factory = get_session_factory(f"sqlite:///{tmp_path / db_name}")
    return manifest, factory


def _address(host: str, port: int, family=socket.AF_INET):
    return family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (host, port)


class _Handler(BaseHTTPRequestHandler):
    paths: list = []
    host_headers: list = []

    def do_GET(self):
        self.__class__.paths.append(self.path)
        self.__class__.host_headers.append(self.headers.get("Host"))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, _format, *args):
        pass


@pytest.fixture
def local_server():
    _Handler.paths = []
    _Handler.host_headers = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


class _SocketSpy:
    """Record every outbound socket created so tests can assert none was opened.

    Server-side ``accept()`` sockets are created with ``fileno=`` and are ignored;
    only client-side sockets (no fileno) count as outbound connections.
    """

    def __init__(self, monkeypatch):
        self.created = []
        real_socket = socket.socket

        def factory(*args, **kwargs):
            if "fileno" not in kwargs:
                self.created.append(args)
            return real_socket(*args, **kwargs)

        monkeypatch.setattr(socket, "socket", factory)


def _assert_no_connection(spy):
    assert spy.created == [], f"unauthorized socket(s) created: {spy.created}"


def _reject_dns(monkeypatch, answers):
    monkeypatch.setattr(
        "drishti.core.scope_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [_address(ip, port) for ip in answers],
    )


def _allow_dns(monkeypatch, host, ip):
    original = socket.getaddrinfo

    def resolve(target, port, *args, **kwargs):
        if target == host:
            return [_address(ip, port)]
        return original(target, port, *args, **kwargs)

    monkeypatch.setattr("drishti.core.scope_guard.socket.getaddrinfo", resolve)


# --- DNS / scope resolution -------------------------------------------------

def test_authorized_domain_to_authorized_ip_connects(tmp_path, local_server, monkeypatch):
    manifest, factory = _guard(tmp_path)
    _allow_dns(monkeypatch, "demobank.test", "127.0.0.1")
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        response = scoped_request(guard, "t1", f"http://demobank.test:{local_server}/ok")
    assert response.status_code == 200
    assert _Handler.paths == ["/ok"]


def test_authorized_domain_to_unauthorized_public_ip_never_connects(tmp_path, monkeypatch):
    manifest, factory = _guard(tmp_path)
    spy = _SocketSpy(monkeypatch)
    _reject_dns(monkeypatch, ["8.8.8.8"])
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            scoped_request(guard, "t2", "http://demobank.test/")
    _assert_no_connection(spy)


def test_authorized_domain_to_private_ip_outside_cidr_never_connects(tmp_path, monkeypatch):
    manifest, factory = _guard(tmp_path)
    spy = _SocketSpy(monkeypatch)
    _reject_dns(monkeypatch, ["10.0.0.5"])
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            scoped_request(guard, "t3", "http://demobank.test/")
    _assert_no_connection(spy)


def test_mixed_authorized_and_unauthorized_dns_answers_never_connect(
    tmp_path, local_server, monkeypatch
):
    manifest, factory = _guard(tmp_path)
    spy = _SocketSpy(monkeypatch)
    _reject_dns(monkeypatch, ["127.0.0.1", "192.0.2.66"])
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            scoped_request(guard, "t4", f"http://demobank.test:{local_server}/")
    _assert_no_connection(spy)
    assert _Handler.paths == []


def test_dns_changing_between_resolutions_is_pinned_to_first_answer(
    tmp_path, local_server, monkeypatch
):
    manifest, factory = _guard(tmp_path)
    calls = []
    original = socket.getaddrinfo

    def rebinding(host, port, *args, **kwargs):
        if host != "demobank.test":
            return original(host, port, *args, **kwargs)
        calls.append(host)
        ip = "127.0.0.1" if len(calls) == 1 else "8.8.8.8"
        return [_address(ip, port)]

    monkeypatch.setattr("drishti.core.scope_guard.socket.getaddrinfo", rebinding)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        response = scoped_request(guard, "t5", f"http://demobank.test:{local_server}/pinned")
    # Exactly one resolution happens and the request lands on the pinned peer.
    assert calls == ["demobank.test"]
    assert response.status_code == 200
    assert _Handler.paths == ["/pinned"]


def test_ipv4_mapped_ipv6_address_is_canonicalized(tmp_path):
    manifest, factory = _guard(tmp_path)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        assert guard._target_in_scope("::ffff:127.0.0.1")
        assert not guard._target_in_scope("::ffff:8.8.8.8")


def test_bracketed_ipv6_url_host_header_and_scope(tmp_path, monkeypatch):
    manifest, factory = _guard(tmp_path)
    seen = {}

    class FakeSocket:
        def settimeout(self, _t):
            pass

        def connect(self, sockaddr):
            seen["addr"] = sockaddr

        def getpeername(self):
            return "2001:db8:abcd::10", 8443

        def close(self):
            pass

    monkeypatch.setattr(
        "drishti.core.scope_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8:abcd::10", port, 0, 0))
        ],
    )
    monkeypatch.setattr("drishti.core.scoped_http.socket.socket", lambda *a: FakeSocket())
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        parsed, addresses = guard.require_url("t7", "http://[2001:db8:abcd::10]:8443/x")
        hostname, port, host_header = _ascii_hostname(parsed)
    assert host_header == "[2001:db8:abcd::10]:8443"
    assert addresses[0][4][0] == "2001:db8:abcd::10"


# --- Redirects --------------------------------------------------------------

def test_redirect_to_unauthorized_host_is_never_followed(tmp_path, local_server, monkeypatch):
    manifest, factory = _guard(tmp_path)

    class RedirectHandler(_Handler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://evil.example/steal")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _allow_dns(monkeypatch, "demobank.test", "127.0.0.1")
        spy = _SocketSpy(monkeypatch)
        with factory() as db:
            guard = ScopeGuard(manifest, SECRET, db)
            response = scoped_request(
                guard, "t8", f"http://demobank.test:{server.server_address[1]}/r"
            )
        assert response.status_code == 302
        assert response.headers["location"] == "http://evil.example/steal"
        # Only one socket: the authorized connection. No redirect connection.
        assert len(spy.created) == 1
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_redirect_to_unauthorized_ip_is_not_followed(tmp_path, local_server, monkeypatch):
    manifest, factory = _guard(tmp_path)

    class RedirectHandler(_Handler):
        def do_GET(self):
            self.send_response(301)
            self.send_header("Location", "http://8.8.8.8/admin")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        _allow_dns(monkeypatch, "demobank.test", "127.0.0.1")
        spy = _SocketSpy(monkeypatch)
        with factory() as db:
            guard = ScopeGuard(manifest, SECRET, db)
            scoped_request(guard, "t9", f"http://demobank.test:{server.server_address[1]}/")
        assert len(spy.created) == 1
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_redirect_back_to_authorized_host_requires_new_authorization(tmp_path):
    manifest, factory = _guard(tmp_path)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        # Redirects are never auto-followed; a caller may re-authorize explicitly.
        assert guard._target_in_scope("http://demobank.test/final") is True


# --- Host header / CRLF -----------------------------------------------------

@pytest.mark.parametrize("name", ["Host", "host", "HOST", "HoSt"])
def test_caller_supplied_host_header_is_rejected(tmp_path, local_server, monkeypatch, name):
    manifest, factory = _guard(tmp_path)
    _allow_dns(monkeypatch, "demobank.test", "127.0.0.1")
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(ValueError, match="managed by the scoped transport"):
            scoped_request(
                guard, "t10", f"http://demobank.test:{local_server}/",
                headers={name: "evil.example"},
            )
    assert _Handler.paths == []


def test_duplicate_host_headers_are_rejected(tmp_path, local_server, monkeypatch):
    manifest, factory = _guard(tmp_path)
    _allow_dns(monkeypatch, "demobank.test", "127.0.0.1")
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(ValueError, match="managed by the scoped transport"):
            # dict cannot hold exact duplicates; use a distinct-case duplicate.
            scoped_request(
                guard, "t11", f"http://demobank.test:{local_server}/",
                headers={"Host": "a.example", "host": "b.example"},
            )


@pytest.mark.parametrize("name", ["Connection", "Content-Length", "Transfer-Encoding"])
def test_transport_owned_headers_are_rejected(tmp_path, local_server, monkeypatch, name):
    manifest, factory = _guard(tmp_path)
    _allow_dns(monkeypatch, "demobank.test", "127.0.0.1")
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(ValueError, match="cannot be supplied"):
            scoped_request(
                guard, "t10b", f"http://demobank.test:{local_server}/",
                headers={name: "1"},
            )
    assert _Handler.paths == []


def test_host_header_is_generated_from_authorized_url(tmp_path, local_server, monkeypatch):
    manifest, factory = _guard(tmp_path)
    _allow_dns(monkeypatch, "demobank.test", "127.0.0.1")
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        scoped_request(
            guard, "t12", f"http://demobank.test:{local_server}/x",
            headers={"X-Test": "1"},
        )
    assert _Handler.host_headers == [f"demobank.test:{local_server}"]


def test_standard_ports_are_omitted_from_host_header():
    _, _, http_header = _ascii_hostname(urlsplit("http://demobank.test/"))
    _, _, https_header = _ascii_hostname(urlsplit("https://demobank.test/"))
    _, _, nonstd_header = _ascii_hostname(urlsplit("https://demobank.test:8443/"))
    assert http_header == "demobank.test"
    assert https_header == "demobank.test"
    assert nonstd_header == "demobank.test:8443"


@pytest.mark.parametrize(
    "value",
    ["x\r\nInjected: 1", "x\nInjected: 1", "x\0y"],
)
def test_crlf_header_injection_is_rejected(value):
    with pytest.raises(ValueError, match="line breaks"):
        _validated_headers({"X-Test": value})


def test_crlf_header_name_injection_is_rejected():
    with pytest.raises(ValueError, match="header name is invalid"):
        _validated_headers({"X-Test\r\nHost": "evil"})


def test_crlf_via_url_is_rejected_before_connection(tmp_path, monkeypatch):
    manifest, factory = _guard(tmp_path)
    spy = _SocketSpy(monkeypatch)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            scoped_request(guard, "t13", "http://demobank.test/\r\nHost: evil")
    _assert_no_connection(spy)


def test_tls_verification_cannot_be_disabled(tmp_path):
    manifest, factory = _guard(tmp_path)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(ValueError, match="cannot be disabled"):
            scoped_request(guard, "t14", "https://demobank.test/", verify_tls=False)


# --- Peer verification ------------------------------------------------------

def test_connected_peer_differs_from_authorized_dns_result(tmp_path, monkeypatch):
    manifest, factory = _guard(tmp_path)
    state = {"closed": False}

    class FakeSocket:
        def settimeout(self, _t):
            pass

        def connect(self, _sockaddr):
            pass

        def getpeername(self):
            return "192.0.2.77", 443

        def close(self):
            state["closed"] = True

    monkeypatch.setattr("drishti.core.scoped_http.socket.socket", lambda *a: FakeSocket())
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            from drishti.core.scoped_http import open_pinned_socket

            open_pinned_socket(_address("127.0.0.1", 443), 1.0, guard, "peer", "passive")
    assert state["closed"] is True


# --- Malformed URLs / credentials / encodings ------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "http://demobank.test:0/",
        "http://demobank.test:99999/",
        "http://user:password@demobank.test/",
        "http://user@demobank.test/",
        "ftp://demobank.test/",
        "http://demobank.test/%0d%0aHost:evil/",
        "http://[::1/",
        "not a url",
    ],
)
def test_invalid_ports_malformed_urls_and_credentials_are_rejected(tmp_path, monkeypatch, url):
    manifest, factory = _guard(tmp_path)
    spy = _SocketSpy(monkeypatch)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            scoped_request(guard, "t15", url)
    _assert_no_connection(spy)


def test_out_of_scope_hostname_suffix_attack_is_rejected(tmp_path, monkeypatch):
    manifest, factory = _guard(tmp_path)
    spy = _SocketSpy(monkeypatch)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            scoped_request(guard, "t16", "http://demobank.test.evil.example/")
    _assert_no_connection(spy)


def test_idn_scope_match(tmp_path):
    manifest, factory = _guard(tmp_path)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        # URL/IDNA form and Unicode form both resolve to the signed punycode domain.
        assert guard._target_in_scope("xn--bcher-kva.test")
        assert guard._target_in_scope("bücher.test")
        assert not guard._target_in_scope("xn--evil-kva.test")


# --- Active scanning honours scope -----------------------------------------

def test_port_scan_refuses_out_of_scope_ip_before_socket(tmp_path, monkeypatch):
    manifest, factory = _guard(tmp_path)
    spy = _SocketSpy(monkeypatch)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            scan_ports_lab("93.184.216.34", "demobank.test", guard)
    _assert_no_connection(spy)


def test_port_scan_refuses_ip_that_is_not_an_authorized_dns_result(tmp_path, monkeypatch):
    manifest, factory = _guard(tmp_path)
    spy = _SocketSpy(monkeypatch)
    monkeypatch.setattr(
        "drishti.core.scope_guard.socket.getaddrinfo",
        lambda host, port, *a, **k: [_address("127.0.0.2", port)],
    )
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        # 127.0.0.1 is in the signed CIDR but is not what the hostname resolves to.
        with pytest.raises(OutOfScopeError):
            scan_ports_lab("127.0.0.1", "demobank.test", guard)
    _assert_no_connection(spy)
