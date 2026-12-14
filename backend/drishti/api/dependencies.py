"""Shared FastAPI dependencies and settings/scope helpers."""

import sys
import yaml

from drishti.core.config import Settings, get_settings as _core_get_settings
from drishti.core.db import get_db

__all__ = ["get_db", "resolve_settings", "scope_org_and_domains"]


def resolve_settings() -> Settings:
    """Returns live Settings, honouring test monkeypatches applied to drishti.main.get_settings."""
    main_mod = sys.modules.get("drishti.main")
    if main_mod is not None:
        override = getattr(main_mod, "get_settings", None)
        if callable(override) and override is not _core_get_settings:
            return override()
    return _core_get_settings()


def scope_org_and_domains() -> tuple[str, list[str]]:
    """Reads org name and authorized domain list from the configured scope manifest."""
    cfg = resolve_settings()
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
