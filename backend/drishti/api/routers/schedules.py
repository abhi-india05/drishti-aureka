from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.core.config import Settings
from drishti.api.schemas import ScheduleCreateRequest, ScheduleUpdateRequest
from drishti.services.scheduler_service import (
    create_schedule,
    delete_schedule,
    list_schedules_payload,
    trigger_schedule_now,
    update_schedule,
)

router = APIRouter(tags=["schedules"])


@router.get("/schedules")
def list_schedules(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return list_schedules_payload(db)


@router.post("/schedules", status_code=201)
def add_schedule(
    req: ScheduleCreateRequest,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("admin"),
):
    return create_schedule(
        db,
        name=req.name,
        mode=req.mode,
        interval_minutes=req.interval_minutes,
        enabled=req.enabled,
        actor=principal.principal,
    )


@router.patch("/schedules/{schedule_id}")
def patch_schedule(
    schedule_id: int,
    req: ScheduleUpdateRequest,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("admin"),
):
    return update_schedule(
        db,
        schedule_id,
        mode=req.mode,
        interval_minutes=req.interval_minutes,
        enabled=req.enabled,
        actor=principal.principal,
    )


@router.delete("/schedules/{schedule_id}")
def remove_schedule(
    schedule_id: int,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("admin"),
):
    return delete_schedule(db, schedule_id, actor=principal.principal)


@router.post("/schedules/{schedule_id}/trigger")
def trigger_schedule(
    schedule_id: int,
    wait: bool = Query(default=False),
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    principal: AuthenticatedPrincipal = require_role("admin"),
):
    return trigger_schedule_now(
        db,
        schedule_id,
        settings=cfg,
        wait=wait,
        actor=principal.principal,
    )
