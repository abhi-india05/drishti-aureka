"""Centralized FastAPI exception handlers preventing raw internal error leakage (SEC-07)."""

from __future__ import annotations

import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from drishti.core.migrations import MigrationIntegrityError
from drishti.core.scope_guard import OutOfScopeError
from drishti.services.scan_service import ScanConflictError
from drishti.stages.orchestrator import ScanCancelledError, ScanTimeoutError

logger = logging.getLogger(__name__)


def _req_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(OutOfScopeError)
    async def _handle_out_of_scope(request: Request, exc: OutOfScopeError):
        logger.warning(
            "Out-of-scope action blocked: %s",
            str(exc),
            extra={"request_id": _req_id(request), "path": request.url.path},
        )
        return JSONResponse(
            status_code=403,
            content={"detail": str(exc), "error_code": "out_of_scope", "request_id": _req_id(request)},
        )

    @app.exception_handler(ScanConflictError)
    async def _handle_scan_conflict(request: Request, exc: ScanConflictError):
        return JSONResponse(
            status_code=409,
            content={"detail": str(exc), "error_code": "scan_already_running", "request_id": _req_id(request)},
        )

    @app.exception_handler(ScanCancelledError)
    async def _handle_scan_cancelled(request: Request, exc: ScanCancelledError):
        return JSONResponse(
            status_code=409,
            content={"detail": "Scan was cancelled.", "error_code": "scan_cancelled", "request_id": _req_id(request)},
        )

    @app.exception_handler(ScanTimeoutError)
    async def _handle_scan_timeout(request: Request, exc: ScanTimeoutError):
        return JSONResponse(
            status_code=504,
            content={"detail": "Scan exceeded configured timeout.", "error_code": "scan_timeout", "request_id": _req_id(request)},
        )

    @app.exception_handler(MigrationIntegrityError)
    async def _handle_migration_integrity(request: Request, exc: MigrationIntegrityError):
        logger.error("Database migration integrity error", extra={"request_id": _req_id(request)})
        return JSONResponse(
            status_code=503,
            content={
                "detail": "Database schema integrity check failed. Service unavailable.",
                "error_code": "migration_integrity_error",
                "request_id": _req_id(request),
            },
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected(request: Request, exc: Exception):
        rid = _req_id(request)
        logger.exception("Unhandled server exception", extra={"request_id": rid, "path": request.url.path})
        return JSONResponse(
            status_code=500,
            content={
                "detail": "An internal server error occurred. Reference the request_id in server logs.",
                "error_code": "internal_server_error",
                "request_id": rid,
            },
        )
