import hashlib
import hmac
import ipaddress
import json
from urllib.parse import urlsplit
from datetime import datetime, timezone
from pathlib import Path
import yaml
from sqlalchemy import desc
from sqlalchemy.orm import Session
from drishti.core.models import AuditLog


class OutOfScopeError(Exception):
    """Raised whenever a collector attempts an unauthorised target or technique."""


def canonical_manifest_bytes(data: dict) -> bytes:
    body = {k: v for k, v in data.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign_manifest(path: Path, secret: str) -> str:
    if not secret or len(secret.encode("utf-8")) < 32:
        raise OutOfScopeError("SCOPE_SECRET must be set to a random value of at least 32 bytes.")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    sig = hmac.new(secret.encode(), canonical_manifest_bytes(data), hashlib.sha256).hexdigest()
    data["signature"] = sig
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return sig


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


class ScopeGuard:
    def __init__(self, manifest_path: Path, secret: str, db: Session):
        self.db = db
        if not secret or len(secret.encode("utf-8")) < 32:
            raise OutOfScopeError("SCOPE_SECRET must be set to a random value of at least 32 bytes.")
        self.manifest_path = manifest_path
        self.manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        expected = hmac.new(
            secret.encode(), canonical_manifest_bytes(self.manifest), hashlib.sha256
        ).hexdigest()
        actual = str(self.manifest.get("signature", ""))
        if not hmac.compare_digest(expected, actual):
            raise OutOfScopeError("Scope manifest HMAC-SHA256 signature verification failed.")

        now = datetime.now(timezone.utc)
        vf = _parse_iso(str(self.manifest.get("valid_from", "2020-01-01T00:00:00Z")))
        vt = _parse_iso(str(self.manifest.get("valid_to", "2030-12-31T23:59:59Z")))
        if not (vf <= now <= vt):
            raise OutOfScopeError("Scope manifest validity window has expired or is not yet active.")

        self.org = self.manifest.get("org", "Unknown Org")
        self.domains = [d.lower().lstrip(".") for d in self.manifest.get("domains", [])]
        self.cidrs = [ipaddress.ip_network(c) for c in self.manifest.get("cidrs", [])]
        self.techniques = set(self.manifest.get("techniques", ["passive"]))

    def _log(self, action: str, target: str, technique: str, allowed: bool, reason: str):
        last = self.db.query(AuditLog).order_by(desc(AuditLog.id)).first()
        prev_hash = last.row_hash if last else "0" * 64
        ts = datetime.now(timezone.utc).replace(microsecond=0)
        payload = f"{prev_hash}|{ts.isoformat()}|{action}|{target}|{technique}|{allowed}|{reason}"
        row_hash = hashlib.sha256(payload.encode()).hexdigest()
        self.db.add(AuditLog(
            ts=ts,
            action=action,
            target=target,
            technique=technique,
            allowed=allowed,
            reason=reason,
            prev_hash=prev_hash,
            row_hash=row_hash,
        ))
        self.db.commit()

    def _target_in_scope(self, target: str) -> bool:
        """Parse hostnames and IP literals safely, including bracketed IPv6 URLs."""
        raw = target.strip()
        if not raw:
            return False
        try:
            direct_ip = ipaddress.ip_address(raw)
            return any(direct_ip.version == net.version and direct_ip in net for net in self.cidrs)
        except ValueError:
            pass
        try:
            parsed = urlsplit(raw if "://" in raw else f"//{raw}")
            host = parsed.hostname
        except ValueError:
            return False
        if not host:
            return False
        clean = host.rstrip(".").lower()
        try:
            ip = ipaddress.ip_address(clean)
            return any(ip.version == net.version and ip in net for net in self.cidrs)
        except ValueError:
            # Reject malformed IP-looking strings rather than treating them as DNS names.
            if any(ch in clean for ch in ":[]"):
                return False
            return any(clean == d or clean.endswith(f".{d}") for d in self.domains)

    def require_url(self, action: str, url: str, technique: str = "passive") -> None:
        """Authorize the URL's host before an HTTP client is allowed to request it.

        HTTP clients must keep automatic redirects disabled and call this method
        again for every redirect target. This check intentionally does not claim
        to pin DNS resolution to the eventual socket peer.
        """
        try:
            parsed = urlsplit(url)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                raise ValueError("only absolute http(s) URLs are permitted")
            _ = parsed.port  # Forces validation of malformed ports.
        except ValueError as exc:
            self._log(action, url, technique, False, f"invalid URL: {exc}")
            raise OutOfScopeError(f"Invalid target URL '{url}'.") from exc
        self.require(action, parsed.hostname, technique)

    def require(self, action: str, target: str, technique: str = "passive") -> None:
        if technique not in self.techniques:
            self._log(action, target, technique, False, f"technique '{technique}' disallowed")
            raise OutOfScopeError(f"Technique '{technique}' is not permitted by scope manifest.")
        if not self._target_in_scope(target):
            self._log(action, target, technique, False, "target outside authorised domains/CIDRs")
            raise OutOfScopeError(f"Target '{target}' is outside authorised scope.")
        self._log(action, target, technique, True, "ok")


def verify_audit_chain(db: Session) -> dict:
    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    prev = "0" * 64
    for r in rows:
        ts_val = r.ts.replace(tzinfo=timezone.utc) if r.ts.tzinfo is None else r.ts
        payload = f"{r.prev_hash}|{ts_val.isoformat()}|{r.action}|{r.target}|{r.technique}|{r.allowed}|{r.reason}"
        expected = hashlib.sha256(payload.encode()).hexdigest()
        if r.prev_hash != prev or expected != r.row_hash:
            return {"valid": False, "entries": len(rows), "broken_at_id": r.id}
        prev = r.row_hash
    return {"valid": True, "entries": len(rows), "broken_at_id": None}
