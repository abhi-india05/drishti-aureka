from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.core.models import Evidence
from drishti.services.temporal import resolve_scan_param, validate_completed_scan

router = APIRouter(tags=["evidence"])


@router.get("/evidence/{subject_type}/{subject_id}")
def get_evidence(
    subject_type: str,
    subject_id: int,
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sid = resolve_scan_param(scan_id, scan)
    validate_completed_scan(db, sid)
    q = db.query(Evidence).filter(Evidence.subject_type == subject_type, Evidence.subject_id == subject_id)
    if sid is not None:
        q = q.filter(Evidence.scan_id <= sid)
    rows = q.order_by(Evidence.id.desc()).all()
    return [
        {
            "id": e.id, "scan_id": e.scan_id, "source": e.source, "method": e.method,
            "weight": e.weight, "raw": e.raw, "observed_at": e.observed_at.isoformat(),
        }
        for e in rows
    ]
