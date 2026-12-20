"""Drishti FastAPI application entrypoint and factory (v1.1 reliability & security hardened)."""

from contextlib import asynccontextmanager
import logging
import os
import time
import uuid
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from drishti.api.errors import register_exception_handlers
from drishti.api.routers import ALL_ROUTERS
from drishti.api.schemas import (
    API_SORT_FIELDS,
    FeedbackRequest,
    FeedbackReviewRequest,
    RetrainRequest,
    SORT_DIRECTIONS,
    ScanRequest,
)
from drishti.core.config import Settings, get_settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.logging_config import configure_logging
from drishti.core.recovery import reconcile_interrupted_scans
from drishti.engines.sbom_engine import MAX_SBOM_PAYLOAD_BYTES
from drishti.services.scheduler_service import start_background_scheduler, stop_background_scheduler
from drishti.services.temporal import (
    _active_at_scan,
    _resolve_scan_param,
    _third_parties_at_scan,
    _validate_completed_scan,
)
from drishti.stages.orchestrator import run_full_scan

logger = logging.getLogger("drishti.api")


def _should_reconcile_on_startup() -> bool:
    if os.getenv("DRISHTI_RECONCILE_ON_STARTUP", "1").strip().lower() in {"0", "false", "no"}:
        return False
    return "PYTEST_CURRENT_TEST" not in os.environ and "pytest" not in os.environ.get("_", "")


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    cfg: Settings = getattr(_app.state, "settings", None) or get_settings()
    configure_logging(cfg.log_level)
    if not cfg.effective_auth_enabled:
        logger.warning(
            "API running in explicit local development mode without RBAC (deployment_mode=%s).",
            cfg.deployment_mode,
        )
    elif cfg.is_remote and not cfg.api_keys_raw.strip():
        logger.error(
            "Remote deployment detected (deployment_mode=%s) with no DRISHTI_API_KEYS; API will fail closed (503).",
            cfg.deployment_mode,
        )
    if _should_reconcile_on_startup():
        try:
            factory = get_session_factory(cfg.db_url)
            with factory() as db:
                result = reconcile_interrupted_scans(db)
            if result["reconciled"]:
                logger.info(
                    "Reconciled %s interrupted scan(s): %s",
                    result["reconciled"],
                    result["scan_ids"],
                )
        except Exception as exc:
            logger.warning("Startup scan reconciliation skipped (%s): %s", type(exc).__name__, exc)
    if cfg.scheduler_enabled and _should_reconcile_on_startup():
        start_background_scheduler(settings=cfg)
    try:
        yield
    finally:
        stop_background_scheduler()


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings if settings is not None else get_settings()
    configure_logging(cfg.log_level)

    application = FastAPI(
        title="Drishti EASM & Supply Chain Intelligence API",
        version="1.1.0",
        lifespan=_lifespan,
    )
    application.state.settings = cfg
    application.state.explicit_settings = settings is not None

    allowed_origins = [o for o in cfg.cors_origins if o and o != "*"]
    if not allowed_origins:
        allowed_origins = ["http://localhost:5173", "http://127.0.0.1:5173"]
    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
    )

    trusted_hosts = list(cfg.trusted_hosts) or ["localhost", "127.0.0.1", "testserver"]
    application.add_middleware(TrustedHostMiddleware, allowed_hosts=trusted_hosts)

    max_sbom_request_bytes = MAX_SBOM_PAYLOAD_BYTES + 500_000

    @application.middleware("http")
    async def _request_id_and_logging(request: Request, call_next):
        if request.url.path == "/sbom/ingest" and request.method == "POST":
            declared_raw = request.headers.get("content-length")
            try:
                declared_length = int(declared_raw) if declared_raw is not None else 0
            except ValueError:
                declared_length = 0
            if declared_length > max_sbom_request_bytes:
                logger.warning(
                    "Rejected oversized SBOM ingest request (%s bytes > %s limit)",
                    declared_length,
                    max_sbom_request_bytes,
                )
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"SBOM upload exceeds maximum request size ({max_sbom_request_bytes} bytes)."},
                )
        req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:16]
        request.state.request_id = req_id
        t0 = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        response.headers["X-Request-ID"] = req_id
        logger.info(
            "HTTP %s %s -> %s",
            request.method,
            request.url.path,
            response.status_code,
            extra={
                "request_id": req_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": elapsed_ms,
                "actor": getattr(request.state, "actor", None),
            },
        )
        return response

    register_exception_handlers(application)

    for router in ALL_ROUTERS:
        application.include_router(router)

    return application


app = create_app()

__all__ = [
    "app",
    "create_app",
    "get_db",
    "get_settings",
    "run_full_scan",
    "ScanRequest",
    "FeedbackRequest",
    "FeedbackReviewRequest",
    "RetrainRequest",
    "API_SORT_FIELDS",
    "SORT_DIRECTIONS",
    "_active_at_scan",
    "_resolve_scan_param",
    "_validate_completed_scan",
    "_third_parties_at_scan",
    "_should_reconcile_on_startup",
    "_lifespan",
]
