"""Drishti v1.2 Security Tests: Feed Allowlist, SSRF/Private IP Denial, Redirect/Size Rejection, Zero IOC Probing & RBAC."""

from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient

from drishti.core.config import Settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.main import create_app
from drishti.services.threat_intel_adapters import (
    CISA_KEV_LIVE_URL,
    FeedTransportError,
    _resolve_public_peer_ip,
    safe_fetch_approved_feed_json,
    validate_approved_feed_url,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_feed_transport_rejects_arbitrary_destinations_and_private_ssrf_ips():
    # Arbitrary / HTTP / metadata destinations rejected unconditionally
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "https://evil-unapproved-feed.example/iocs.json",
        "http://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "file:///etc/passwd",
    ):
        with pytest.raises(FeedTransportError):
            validate_approved_feed_url(bad_url)

    # DNS resolving to private / loopback / link-local IP rejected (SSRF/rebinding defense)
    for bad_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "172.16.0.10", "::1"):
        fake_addr = [(2, 1, 6, "", (bad_ip, 443))]
        with patch("drishti.services.threat_intel_adapters.socket.getaddrinfo", return_value=fake_addr):
            with pytest.raises(FeedTransportError, match="non-public IP"):
                _resolve_public_peer_ip("www.cisa.gov", 443)


def test_feed_transport_rejects_redirects_and_oversized_responses():
    # Mock a 302 redirect response from an approved host -> MUST be rejected!
    fake_resp_302 = MagicMock()
    fake_resp_302.status = 302
    fake_conn = MagicMock()
    fake_conn.getresponse.return_value = fake_resp_302

    with patch("drishti.services.threat_intel_adapters._resolve_public_peer_ip", return_value="93.184.216.34"), \
         patch("drishti.services.threat_intel_adapters.socket.create_connection", return_value=MagicMock()), \
         patch("drishti.services.threat_intel_adapters.ssl.create_default_context") as mock_ssl, \
         patch("drishti.services.threat_intel_adapters.http.client.HTTPSConnection", return_value=fake_conn):
        mock_ssl.return_value.wrap_socket.return_value = MagicMock()
        with pytest.raises(FeedTransportError, match="redirect"):
            safe_fetch_approved_feed_json(CISA_KEV_LIVE_URL, rate_limit_key="test-redir")

    # Mock an oversized 200 response exceeding max_response_bytes -> MUST be rejected!
    fake_resp_big = MagicMock()
    fake_resp_big.status = 200
    fake_resp_big.read.return_value = b"x" * 2048
    fake_conn_big = MagicMock()
    fake_conn_big.getresponse.return_value = fake_resp_big

    with patch("drishti.services.threat_intel_adapters._resolve_public_peer_ip", return_value="93.184.216.34"), \
         patch("drishti.services.threat_intel_adapters.socket.create_connection", return_value=MagicMock()), \
         patch("drishti.services.threat_intel_adapters.ssl.create_default_context") as mock_ssl, \
         patch("drishti.services.threat_intel_adapters.http.client.HTTPSConnection", return_value=fake_conn_big):
        mock_ssl.return_value.wrap_socket.return_value = MagicMock()
        with pytest.raises(FeedTransportError, match="exceeded max_response_bytes"):
            safe_fetch_approved_feed_json(CISA_KEV_LIVE_URL, max_response_bytes=1024, rate_limit_key="test-size")


def test_offline_sync_never_opens_sockets_and_enforces_rbac_and_live_gate(tmp_path: Path):
    test_scope = tmp_path / "scope.yaml"
    test_scope.write_text((REPO_ROOT / "scope.lab.example.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    secret = "drishti-v12-ti-security-rbac-32-bytes"
    sign_manifest(test_scope, secret)
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'ti_sec.db'}")

    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'ti_sec.db'}",
        scope_file=test_scope,
        scope_secret=secret,
        lab_dir=REPO_ROOT / "lab",
        cache_dir=REPO_ROOT / "data" / "cache",
        deployment_mode="production",
        auth_enabled=True,
        api_keys_raw="viewer:v1:v-key,analyst:a1:a-key,admin:adm1:adm-key",
        cors_origins=("https://ti.bank.internal",),
        trusted_hosts=("ti.bank.internal", "testserver"),
        threat_intel_live_enabled=False,
    )
    sec_app = create_app(cfg)

    def _ov():
        with SessionLocal() as db:
            yield db

    sec_app.dependency_overrides[get_db] = _ov
    client = TestClient(sec_app)

    # Unauthenticated blocked (401)
    assert client.get("/threat-intel/overview").status_code == 401
    assert client.post("/threat-intel/feeds/sync", json={}).status_code == 401

    # Viewer can read, cannot correlate/sync/configure (403)
    h_v = {"Authorization": "Bearer v-key"}
    assert client.get("/threat-intel/overview", headers=h_v).status_code == 200
    assert client.post("/threat-intel/correlate", headers=h_v).status_code == 403
    assert client.post("/threat-intel/feeds/sync", headers=h_v, json={}).status_code == 403
    assert client.patch("/threat-intel/feeds/offline_fixture", headers=h_v, json={"enabled": True}).status_code == 403

    # Analyst can correlate, cannot sync/configure feeds (403)
    h_a = {"Authorization": "Bearer a-key"}
    assert client.post("/threat-intel/correlate", headers=h_a).status_code == 200
    assert client.post("/threat-intel/feeds/sync", headers=h_a, json={}).status_code == 403

    # Admin cannot enable live external feed while DRISHTI_TI_LIVE_ENABLED=false (400)
    h_adm = {"Authorization": "Bearer adm-key"}
    assert client.patch("/threat-intel/feeds/cisa_kev_live", headers=h_adm, json={"enabled": True}).status_code == 400

    # Offline sync performs ZERO outbound socket connections (never contacts IOC URLs!)
    with patch("socket.create_connection", side_effect=AssertionError("Offline TI sync must never open sockets!")):
        r_sync = client.post("/threat-intel/feeds/sync", headers=h_adm, json={"correlate": True})
        assert r_sync.status_code == 200

    with SessionLocal() as db:
        assert verify_audit_chain(db)["valid"] is True
