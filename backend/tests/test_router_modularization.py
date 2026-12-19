"""Structural & FastAPI Router Modularization Tests (24 routers / 71 unique routes)."""

import ast
import importlib
from pathlib import Path

from drishti.api.routers import ALL_ROUTERS
import drishti.main as main_module
from drishti.main import app, create_app

BACKEND_ROOT = Path(__file__).resolve().parents[1]
MAIN_PATH = BACKEND_ROOT / "drishti" / "main.py"

ROUTER_MODULE_NAMES = [
    "drishti.api.routers.health",
    "drishti.api.routers.scans",
    "drishti.api.routers.schedules",
    "drishti.api.routers.overview",
    "drishti.api.routers.assets",
    "drishti.api.routers.infrastructure",
    "drishti.api.routers.technologies",
    "drishti.api.routers.apis",
    "drishti.api.routers.feedback",
    "drishti.api.routers.attribution_models",
    "drishti.api.routers.vulnerabilities",
    "drishti.api.routers.third_parties",
    "drishti.api.routers.graph",
    "drishti.api.routers.evidence",
    "drishti.api.routers.board_brief",
    "drishti.api.routers.benchmarks",
    "drishti.api.routers.audit",
    "drishti.api.routers.notifications",
    "drishti.api.routers.remediations",
    "drishti.api.routers.lookalikes",
    "drishti.api.routers.query",
    "drishti.api.routers.threat_intel",
    "drishti.api.routers.sbom",
    "drishti.api.routers.integrations",
]


def test_main_module_is_thin_and_contains_no_inline_route_decorators():
    src = MAIN_PATH.read_text(encoding="utf-8")
    lines = src.splitlines()
    assert len(lines) <= 185, f"main.py should remain a thin entrypoint, got {len(lines)} lines"
    assert 'allow_origins=["*"]' not in src, "Wildcard CORS must not exist in main.py"

    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                dec_src = ast.unparse(dec)
                assert not dec_src.startswith("app."), f"Inline route decorator left in main.py: @{dec_src}"


def test_all_24_routers_import_cleanly_without_circular_imports():
    assert len(ALL_ROUTERS) == 24
    for mod_name in ROUTER_MODULE_NAMES:
        mod = importlib.import_module(mod_name)
        assert hasattr(mod, "router"), f"{mod_name} missing router"


def test_create_app_factory_registers_71_unique_routes():
    fresh_app = create_app()
    seen: list[tuple[str, str]] = []
    for route in fresh_app.routes:
        path = getattr(route, "path", None)
        methods = getattr(route, "methods", None) or set()
        if not path or path in ("/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"):
            continue
        for m in methods:
            if m in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                seen.append((m, path))
    assert len(seen) == 71, f"Expected 71 routes, got {len(seen)}: {sorted(seen)}"
    assert len(set(seen)) == 71, "Duplicate (method, path) route detected!"


def test_main_compatibility_reexports_preserved():
    for symbol in (
        "app",
        "create_app",
        "get_db",
        "get_settings",
        "run_full_scan",
        "ScanRequest",
        "FeedbackRequest",
        "FeedbackReviewRequest",
        "RetrainRequest",
        "_active_at_scan",
    ):
        assert hasattr(main_module, symbol), f"drishti.main missing compat re-export: {symbol}"
    assert app is not None
