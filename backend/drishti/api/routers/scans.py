from typing import Literal
from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.core.config import Settings
from drishti.api.schemas import ScanRequest
from drishti.core.models import ChangeEvent, Scan
from drishti.services.scan_service import (
    get_scan_payload,
    get_scan_progress_payload,
    list_scans_payload,
    request_scan_cancellation,
    start_scan_async,
    start_scan_sync,
)
from drishti.services.scheduler_service import compare_scans_payload
from drishti.services.temporal import resolve_scan_param, validate_completed_scan

router = APIRouter(tags=["scans"])


@router.post("/scans")
def trigger_scan(
    req: ScanRequest,
    response: Response,
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("admin"),
):
    input_ctx = {
        k: v
        for k, v in {
            'organization': req.organization.strip() if req.organization else None,
            'root_domain': req.root_domain.strip().lower().rstrip('.') if req.root_domain else None,
        }.items()
        if v
    } or None
    if req.wait:
        return start_scan_sync(
            db,
            mode=req.mode,
            fixture_extra_forgotten=req.fixture_extra_forgotten,
            settings=cfg,
            input_context=input_ctx,
        )
    response.status_code = 202
    return start_scan_async(
        db,
        mode=req.mode,
        fixture_extra_forgotten=req.fixture_extra_forgotten,
        settings=cfg,
        input_context=input_ctx,
    )


@router.get("/scans")
def list_scans(
    status: str | None = Query(default=None),
    order: Literal["asc", "desc"] = Query(default="desc"),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return list_scans_payload(db, status=status, order=order)


@router.get("/scans/compare")
def compare_scans(
    scan_a: int = Query(...),
    scan_b: int = Query(...),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return compare_scans_payload(db, scan_a_id=scan_a, scan_b_id=scan_b)


@router.get("/scans/{scan_id}")
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return get_scan_payload(db, scan_id)


@router.get("/scans/{scan_id}/progress")
def get_scan_progress(
    scan_id: int,
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return get_scan_progress_payload(db, scan_id)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("admin"),
):
    return request_scan_cancellation(db, scan_id, actor=principal.principal)


@router.get("/changes")
def list_changes(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    entity_type: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sid = resolve_scan_param(scan_id, scan)
    if sid is not None:
        target_scan = validate_completed_scan(db, sid)
    else:
        target_scan = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).first()
        if target_scan is None:
            return []
    assert target_scan is not None

    q = db.query(ChangeEvent).filter(ChangeEvent.scan_id == target_scan.id)
    if entity_type:
        q = q.filter(ChangeEvent.entity_type == entity_type.strip().lower())
    rows = q.order_by(ChangeEvent.id.desc()).all()
    fallback_ts = target_scan.finished_at.isoformat() if target_scan.finished_at else target_scan.started_at.isoformat()
    return [
        {
            "id": c.id,
            "scan_id": c.scan_id,
            "entity_type": c.entity_type,
            "entity_key": c.entity_key,
            "event_type": c.event_type,
            "diff": c.diff or {},
            "risk_delta": c.risk_delta,
            "significance": c.significance,
            "observed_at": (c.diff or {}).get("observed_at") or fallback_ts,
        }
        for c in rows
    ]
