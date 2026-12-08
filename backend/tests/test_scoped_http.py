import ipaddress
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from drishti.core.db import get_session_factory
from drishti.core.scope_guard import OutOfScopeError, ScopeGuard, sign_manifest
from drishti.core.scoped_http import open_pinned_socket, scoped_request


SECRET = "unit-test-secret-material-at-least-32-bytes"


def _guard(tmp_path: Path):
    manifest = tmp_path / "scope.yaml"
    manifest.write_text(
        """org: Test
domains:
  - demobank.test
cidrs:
  - 127.0.0.0/8
techniques:
  - passive
  - active_lab
valid_from: "2025-01-01T00:00:00Z"
valid_to: "2030-12-31T23:59:59Z"
signature: ""
""",
        encoding="utf-8",
    )
    sign_manifest(manifest, SECRET)
    factory = get_session_factory(f"sqlite:///{tmp_path / 'scope.db'}")
    return manifest, factory


class _Handler(BaseHTTPRequestHandler):
    paths = []
    host_headers = []

    def do_GET(self):
        self.__class__.paths.append(self.path)
        self.__class__.host_headers.append(self.headers.get("Host"))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://outside.example/private")
            self.end_headers()
            return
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


def _address(host: str, port: int):
    return socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (host, port)


def test_scoped_request_uses_one_authorized_resolution_and_does_not_follow_redirects(
    tmp_path: Path, local_server, monkeypatch
):
    manifest, factory = _guard(tmp_path)
    original_getaddrinfo = socket.getaddrinfo
    resolutions = []

    def controlled_getaddrinfo(host, port, *args, **kwargs):
        if host == "demobank.test":
            resolutions.append((host, port))
            ip = "127.0.0.1" if len(resolutions) == 1 else "8.8.8.8"
            return [_address(ip, port)]
        return original_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", controlled_getaddrinfo)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        response = scoped_request(
            guard, "test_http", f"http://demobank.test:{local_server}/redirect"
        )

    assert response.status_code == 302
    assert response.headers["location"] == "http://outside.example/private"
    assert len(resolutions) == 1
    assert _Handler.paths == ["/redirect"]
    assert _Handler.host_headers == [f"demobank.test:{local_server}"]


def test_scoped_request_rejects_mixed_in_scope_and_out_of_scope_dns_answers(
    tmp_path: Path, local_server, monkeypatch
):
    manifest, factory = _guard(tmp_path)

    def mixed_getaddrinfo(_host, port, *args, **kwargs):
        return [_address("127.0.0.1", port), _address("8.8.8.8", port)]

    monkeypatch.setattr(socket, "getaddrinfo", mixed_getaddrinfo)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            scoped_request(guard, "test_http", f"http://demobank.test:{local_server}/")

    assert _Handler.paths == []


def test_scoped_request_rejects_empty_dns_answer(tmp_path: Path, monkeypatch):
    manifest, factory = _guard(tmp_path)
    monkeypatch.setattr("drishti.core.scope_guard.socket.getaddrinfo", lambda *args: [])
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError, match="No addresses"):
            scoped_request(guard, "test_http", "http://demobank.test/")


def test_scoped_request_rejects_zero_port_before_resolution(tmp_path: Path, monkeypatch):
    manifest, factory = _guard(tmp_path)

    def deny_resolution(*_args, **_kwargs):
        raise AssertionError("invalid port must be rejected before DNS")

    monkeypatch.setattr("drishti.core.scope_guard.socket.getaddrinfo", deny_resolution)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError, match="Invalid target URL"):
            scoped_request(guard, "test_http", "http://demobank.test:0/")


def test_pinned_socket_rejects_peer_that_differs_from_authorized_address(
    tmp_path: Path, monkeypatch
):
    manifest, factory = _guard(tmp_path)
    sock_state = {"closed": False}

    class FakeSocket:
        def settimeout(self, _timeout):
            pass

        def connect(self, _sockaddr):
            pass

        def getpeername(self):
            return "127.0.0.2", 1234

        def close(self):
            sock_state["closed"] = True

    monkeypatch.setattr("drishti.core.scoped_http.socket.socket", lambda *args: FakeSocket())
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        with pytest.raises(OutOfScopeError):
            open_pinned_socket(
                _address("127.0.0.1", 80), 1.0, guard, "test_peer", "passive"
            )

    assert sock_state["closed"] is True


def test_scope_accepts_ipv4_mapped_ipv6_address(tmp_path: Path):
    manifest, factory = _guard(tmp_path)
    with factory() as db:
        guard = ScopeGuard(manifest, SECRET, db)
        assert guard._target_in_scope(str(ipaddress.ip_address("::ffff:127.0.0.1")))
