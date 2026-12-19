"""Shared FastAPI dependencies and authoritative per-application settings resolution (v1.1 WP1)."""

from __future__ import annotations

import sys
import yaml
from fastapi import Depends, Request

from drishti.core.config import Settings, get_settings as _core_get_settings
from drishti.core.db import get_db

__all__ = ["get_db", "get_request_settings", "resolve_settings", "scope_org_and_domains"]


def resolve_settings(request: Request | None = None) -> Settings:
    """Returns the authoritative Settings for the active FastAPI application instance."""
    if request is not None:
        state = getattr(request.app, "state", None)
        if state is not None and getattr(state, "explicit_settings", False) and getattr(state, "settings", None) is not None:
            return state.settings

    main_mod = sys.modules.get("drishti.main")
    if main_mod is not None:
        override = getattr(main_mod, "get_settings", None)
        if callable(override) and override is not _core_get_settings:
            return override()

    if request is not None:
        state = getattr(request.app, "state", None)
        if state is not None and getattr(state, "settings", None) is not None:
            return state.settings

    return _core_get_settings()


def get_request_settings(request: Request) -> Settings:
    return resolve_settings(request)


def scope_org_and_domains(
    request: Request | None = None,
    settings: Settings | None = None,
) -> tuple[str, list[str]]:
    cfg = settings or resolve_settings(request)
    if cfg.scope_file.exists():
        try:
            data = yaml.safe_load(cfg.scope_file.read_text(encoding="utf-8")) or {}
            org = str(data.get("org") or "Demo Bank Ltd")
            domains = [str(d).lower().lstrip(".") for d in data.get("domains", []) if d]
            if domains:
                return org, domains
        except Exception:
            pass
    return "Demo Bank Ltd", ["demobank.test"]
