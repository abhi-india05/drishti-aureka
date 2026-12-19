from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings, scope_org_and_domains
from drishti.core.config import Settings
from drishti.core.models import Scan
from drishti.engines.board_brief import build_board_brief
from drishti.engines.compliance import REGULATORY_DISCLAIMER
from drishti.services.temporal import resolve_scan_param, validate_completed_scan

router = APIRouter(tags=["board_brief"])


@router.get("/board-brief")
def get_board_brief(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    include_llm: bool = Query(default=False),
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    requested_sid = resolve_scan_param(scan_id, scan)
    completed_scans = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).all()
    if not completed_scans:
        if requested_sid is not None:
            validate_completed_scan(db, requested_sid)
        return {
            "empty": True,
            "message": "No completed scans available yet. Run a scan to generate an executive board brief.",
            "regulatory_disclaimer": REGULATORY_DISCLAIMER,
        }

    if requested_sid is not None:
        target_scan = validate_completed_scan(db, requested_sid)
    else:
        target_scan = completed_scans[0]
    assert target_scan is not None
    is_historical = target_scan.id != completed_scans[0].id
    org_name, _ = scope_org_and_domains(settings=cfg)
    return build_board_brief(
        db,
        scan=target_scan,
        is_historical=is_historical,
        org_name=org_name,
        settings=cfg,
        include_llm=include_llm,
    )
