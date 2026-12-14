"""Role-Based Access Control (RBAC) authentication for Drishti API (Phase D).

Supports `Authorization: Bearer <token>` and `X-API-Key: <token>`.
Configured via `DRISHTI_AUTH_ENABLED=true` and `DRISHTI_API_KEYS`:
    role:principal:secret_or_sha256_hash[,role:principal:secret,...]
Example:
    DRISHTI_API_KEYS=viewer:readonly-bot:key1,analyst:alice:key2,lead_analyst:bob:key3,admin:ops:sha256:<64-hex>

Security properties:
* Constant-time SHA-256 digest comparison (`hmac.compare_digest`).
* Fail-closed: if `auth_enabled=True` and no valid keys are configured, returns HTTP 503.
* When authenticated, `principal.actor_override` enforces server-derived actor identity.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from fastapi import Depends, HTTPException, Request

from drishti.api.dependencies import resolve_settings

ROLE_RANK = {
    "viewer": 1,
    "analyst": 2,
    "lead_analyst": 3,
    "admin": 4,
}


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    principal: str
    role: str
    authenticated: bool

    @property
    def actor_override(self) -> str | None:
        """Returns authoritative server-verified principal name when auth is enforced."""
        return self.principal if self.authenticated else None


def _parse_api_keys(raw: str) -> list[tuple[str, str, str]]:
    """Parses DRISHTI_API_KEYS into [(role, principal, sha256_hex_digest)]."""
    entries: list[tuple[str, str, str]] = []
    for chunk in (raw or "").split(","):
        item = chunk.strip()
        if not item:
            continue
        parts = item.split(":", 2)
        if len(parts) != 3:
            continue
        role, principal, secret_part = parts[0].strip().lower(), parts[1].strip(), parts[2].strip()
        if role not in ROLE_RANK or not principal or not secret_part:
            continue
        if secret_part.startswith("sha256:") and len(secret_part) == 7 + 64:
            digest = secret_part[7:].lower()
        else:
            digest = hashlib.sha256(secret_part.encode("utf-8")).hexdigest()
        entries.append((role, principal, digest))
    return entries


def _extract_token(request: Request) -> str | None:
    auth_hdr = request.headers.get("Authorization", "").strip()
    if auth_hdr.lower().startswith("bearer "):
        tok = auth_hdr[7:].strip()
        if tok:
            return tok
    api_key = request.headers.get("X-API-Key", "").strip()
    if api_key:
        return api_key
    return None


def require_role(min_role: str = "viewer"):
    """FastAPI dependency enforcing minimum RBAC role when DRISHTI_AUTH_ENABLED is active."""
    if min_role not in ROLE_RANK:
        raise ValueError(f"Unknown RBAC role: {min_role!r}")
    required_rank = ROLE_RANK[min_role]

    def _dependency(request: Request) -> AuthenticatedPrincipal:
        cfg = resolve_settings()
        if not cfg.auth_enabled:
            return AuthenticatedPrincipal(principal="local-dev", role="admin", authenticated=False)

        configured = _parse_api_keys(cfg.api_keys_raw)
        if not configured:
            # Fail closed: never allow unauthenticated access when auth is enabled without keys
            raise HTTPException(
                status_code=503,
                detail="Authentication is enabled but no valid DRISHTI_API_KEYS are configured.",
            )

        token = _extract_token(request)
        if not token:
            raise HTTPException(
                status_code=401,
                detail="Authentication required. Provide Authorization: Bearer <token> or X-API-Key header.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        provided_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        matched: tuple[str, str] | None = None
        for role, principal, expected_digest in configured:
            if hmac.compare_digest(provided_digest, expected_digest):
                matched = (role, principal)

        if matched is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid authentication credentials.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        role, principal = matched
        if ROLE_RANK[role] < required_rank:
            raise HTTPException(
                status_code=403,
                detail=f"Insufficient permissions: role '{role}' cannot perform '{min_role}' action.",
            )

        request.state.actor = principal
        return AuthenticatedPrincipal(principal=principal, role=role, authenticated=True)

    return Depends(_dependency)
