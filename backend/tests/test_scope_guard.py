import pytest
from pathlib import Path
from drishti.collectors.dns_ct import collect_dns_records, discover_subdomains_passive_live
from drishti.core.db import get_session_factory
from drishti.core.models import AuditLog
from drishti.core.scope_guard import ScopeGuard, OutOfScopeError, sign_manifest, verify_audit_chain


def test_scope_guard_allows_in_scope_and_blocks_out_of_scope(tmp_path: Path):
    manifest = tmp_path / "scope.yaml"
    manifest.write_text(
        '''org: Demo Bank Ltd
domains:
  - demobank.test
cidrs:
  - 172.28.0.0/24
techniques:
  - passive
valid_from: "2025-01-01T00:00:00Z"
valid_to: "2030-12-31T23:59:59Z"
signature: ""
''',
        encoding="utf-8",
    )
    sign_manifest(manifest, "unit-test-secret-material-at-least-32-bytes")
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'test.db'}")
    with SessionLocal() as db:
        guard = ScopeGuard(manifest, "unit-test-secret-material-at-least-32-bytes", db)
        guard.require("dns_resolve", "www.demobank.test", technique="passive")
        guard.require("ip_lookup", "172.28.0.10", technique="passive")

        with pytest.raises(OutOfScopeError):
            guard.require("dns_resolve", "au-real-bank.com", technique="passive")

        with pytest.raises(OutOfScopeError):
            guard.require("nmap_scan", "172.28.0.10", technique="active_lab")

        chain = verify_audit_chain(db)
        assert chain["valid"] is True
        assert chain["entries"] == 4


def test_scope_guard_parses_urls_and_ipv6_without_colon_truncation(tmp_path: Path):
    manifest = tmp_path / "scope.yaml"
    manifest.write_text(
        """org: Demo
domains:
  - demobank.test
cidrs:
  - 172.28.0.0/24
  - 2001:db8:abcd::/48
techniques:
  - passive
valid_from: "2025-01-01T00:00:00Z"
valid_to: "2030-12-31T23:59:59Z"
signature: ""
""", encoding="utf-8")
    secret = "unit-test-secret-material-at-least-32-bytes"
    sign_manifest(manifest, secret)
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'ipv6.db'}")
    with SessionLocal() as db:
        guard = ScopeGuard(manifest, secret, db)
        assert guard._target_in_scope("https://www.demobank.test:8443/path")
        assert guard._target_in_scope("http://[2001:db8:abcd::10]:8080/")
        assert not guard._target_in_scope("http://[2001:db8:ffff::10]/")
        assert not guard._target_in_scope("https://demobank.test.evil.example/")


def test_lab_dns_does_not_accept_public_ip_for_private_scope(tmp_path: Path, monkeypatch):
    manifest = tmp_path / "scope.yaml"
    manifest.write_text(
        """org: Demo
domains:
  - demobank.test
cidrs:
  - 172.28.0.0/24
techniques:
  - passive
  - active_lab
valid_from: "2025-01-01T00:00:00Z"
valid_to: "2030-12-31T23:59:59Z"
signature: ""
""", encoding="utf-8")
    secret = "unit-test-secret-material-at-least-32-bytes"
    sign_manifest(manifest, secret)
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'dns.db'}")

    class FakeResolver:
        nameservers = ["172.28.0.2"]

        def resolve(self, fqdn, rtype):
            if rtype == "A":
                return ["16.15.255.250"]
            raise RuntimeError("not present")

    monkeypatch.setattr("drishti.collectors.dns_ct._make_resolver", lambda dns_server=None: FakeResolver())

    with SessionLocal() as db:
        guard = ScopeGuard(manifest, secret, db)
        primary_ip, records = collect_dns_records(
            "docs.demobank.test", guard, dns_server="172.28.0.2"
        )
        assert primary_ip is None


def test_external_ct_provider_is_denied_before_dns_or_http(tmp_path: Path, monkeypatch):
    manifest = tmp_path / "scope.yaml"
    manifest.write_text(
        """org: Demo
domains:
  - demobank.test
cidrs:
  - 172.28.0.0/24
techniques:
  - passive
valid_from: "2025-01-01T00:00:00Z"
valid_to: "2030-12-31T23:59:59Z"
signature: ""
""",
        encoding="utf-8",
    )
    secret = "unit-test-secret-material-at-least-32-bytes"
    sign_manifest(manifest, secret)
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'external-provider.db'}")

    def deny_resolution(*_args, **_kwargs):
        raise AssertionError("out-of-scope provider must be rejected before DNS")

    monkeypatch.setattr("drishti.core.scope_guard.socket.getaddrinfo", deny_resolution)
    with SessionLocal() as db:
        guard = ScopeGuard(manifest, secret, db)
        with pytest.raises(OutOfScopeError):
            discover_subdomains_passive_live("demobank.test", guard)
        denied = db.query(AuditLog).filter_by(target="crt.sh", allowed=False).one()
        assert denied.reason == "target outside authorised domains/CIDRs"
