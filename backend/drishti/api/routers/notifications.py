from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.api.schemas import NotificationPreferenceUpdateRequest, NotificationReadRequest
from drishti.services.notification_service import (
    ensure_default_preferences,
    list_notifications_payload,
    mark_all_notifications_read,
    mark_notification_read,
    retry_notification_delivery,
    serialize_preference,
    update_notification_preference,
)

router = APIRouter(tags=["notifications"])


@router.get("/notifications")
def list_notifications(
    is_read: bool | None = Query(default=None),
    severity: str | None = Query(default=None),
    delivery_status: str | None = Query(default=None),
    entity_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return list_notifications_payload(
        db,
        is_read=is_read,
        severity=severity,
        delivery_status=delivery_status,
        entity_type=entity_type,
        limit=limit,
        offset=offset,
    )


@router.post("/notifications/read-all")
def read_all_notifications(
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("analyst"),
):
    return mark_all_notifications_read(db, actor=principal.principal)


@router.get("/notifications/preferences")
def get_notification_preferences(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    rows = ensure_default_preferences(db)
    return [serialize_preference(r) for r in rows]


@router.put("/notifications/preferences/{channel}")
def put_notification_preference(
    channel: str,
    req: NotificationPreferenceUpdateRequest,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("admin"),
):
    return update_notification_preference(
        db,
        channel,
        enabled=req.enabled,
        min_severity=req.min_severity,
        include_entity_types=req.include_entity_types,
        target_summary=req.target_summary,
        actor=principal.principal,
    )


@router.patch("/notifications/{notification_id}/read")
def set_notification_read(
    notification_id: int,
    req: NotificationReadRequest = NotificationReadRequest(),
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("analyst"),
):
    return mark_notification_read(db, notification_id, is_read=req.is_read, actor=principal.principal)


@router.post("/notifications/{notification_id}/retry")
def retry_notification(
    notification_id: int,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("lead_analyst"),
):
    return retry_notification_delivery(db, notification_id, actor=principal.principal)
