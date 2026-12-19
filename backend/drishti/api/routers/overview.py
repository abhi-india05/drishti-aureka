from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.core.config import Settings
from drishti.services.overview_service import build_overview_payload
from drishti.services.temporal import resolve_scan_param

router = APIRouter(tags=["overview"])


@router.get("/overview")
def get_overview(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    requested_sid = resolve_scan_param(scan_id, scan)
    return build_overview_payload(db, requested_sid=requested_sid, settings=cfg)
