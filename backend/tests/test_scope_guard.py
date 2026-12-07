import pytest
from pathlib import Path
from drishti.core.db import get_session_factory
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
    sign_manifest(manifest, "unit-test-secret")
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'test.db'}")
    with SessionLocal() as db:
        guard = ScopeGuard(manifest, "unit-test-secret", db)
        guard.require("dns_resolve", "www.demobank.test", technique="passive")
        guard.require("ip_lookup", "172.28.0.10", technique="passive")

        with pytest.raises(OutOfScopeError):
            guard.require("dns_resolve", "au-real-bank.com", technique="passive")

        with pytest.raises(OutOfScopeError):
            guard.require("nmap_scan", "172.28.0.10", technique="active_lab")

        chain = verify_audit_chain(db)
        assert chain["valid"] is True
        assert chain["entries"] == 4
