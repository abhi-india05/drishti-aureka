"""SIEM, SOAR & ITSM Integration Readiness & Local Test Receiver Router (Phase 6)."""

import uuid
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.api.schemas import IntegrationConfigUpdateRequest, IntegrationTestDispatchRequest
from drishti.core.config import Settings
from drishti.core.models import IntegrationDeliveryLog
from drishti.services.integration_service import dispatch_integration_event, ensure_default_connectors, retry_delivery_log, serialize_connector, serialize_delivery_log, update_connector_config

router = APIRouter(tags=["integrations"])


@router.get("/integrations")
def list_integrations(db: Session = Depends(get_db), _principal: AuthenticatedPrincipal = require_role("viewer")):
    return [serialize_connector(c) for c in ensure_default_connectors(db)]


@router.get("/integrations/deliveries")
def list_integration_deliveries(connector_key: str | None = Query(default=None), limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db), _principal: AuthenticatedPrincipal = require_role("viewer")):
    q = db.query(IntegrationDeliveryLog)
    if connector_key:
        q = q.filter(IntegrationDeliveryLog.connector_key == connector_key.strip().lower())
    return [serialize_delivery_log(r) for r in q.order_by(IntegrationDeliveryLog.id.desc()).limit(limit).all()]


@router.post("/integrations/deliveries/{log_id}/retry")
def post_retry_integration_delivery(log_id: int, db: Session = Depends(get_db), principal: AuthenticatedPrincipal = require_role("lead_analyst")):
    return retry_delivery_log(db, log_id, actor=principal.principal)


@router.patch("/integrations/{connector_key}")
def patch_integration_connector(connector_key: str, req: IntegrationConfigUpdateRequest, db: Session = Depends(get_db), principal: AuthenticatedPrincipal = require_role("admin")):
    return update_connector_config(db, connector_key, enabled=req.enabled, test_mode=req.test_mode, target_url=req.target_url, event_types=req.event_types, actor=principal.principal)


@router.post("/integrations/{connector_key}/test")
def post_test_integration_connector(connector_key: str, req: IntegrationTestDispatchRequest = IntegrationTestDispatchRequest(), db: Session = Depends(get_db), cfg: Settings = Depends(get_request_settings), principal: AuthenticatedPrincipal = require_role("admin")):
    dkey = (req.dedup_key or f"test:{connector_key}:{uuid.uuid4().hex[:10]}").strip()
    return dispatch_integration_event(db, connector_key=connector_key, dedup_key=dkey, event_type=req.event_type, entity_type=req.entity_type, entity_key=req.entity_key, severity=req.severity, summary=req.summary, details={"test_dispatch": True}, settings=cfg, actor=principal.principal)
