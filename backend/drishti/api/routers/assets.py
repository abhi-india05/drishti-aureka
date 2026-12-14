from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.core.models import Asset
from drishti.services.temporal import active_at_scan, resolve_scan_param, validate_completed_scan

router = APIRouter(tags=["assets"])


@router.get("/assets")
def list_assets(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sid = resolve_scan_param(scan_id, scan)
    validate_completed_scan(db, sid)
    assets = sorted(active_at_scan(db.query(Asset), Asset, sid), key=lambda a: (-int(a.criticality or 0), a.id))
    return [
        {
            "id": a.id, "fqdn": a.fqdn, "ip": a.ip, "env": a.env, "env_conf": a.env_conf,
            "in_inventory": a.in_inventory, "is_shadow": a.is_shadow,
            "attribution_score": a.attribution_score, "attribution_expl": a.attribution_expl,
            "attribution_model_version": a.attribution_model_version or "synthetic-baseline",
            "analyst_label": a.analyst_label, "criticality": a.criticality, "journeys": a.journeys,
            "infra_info": a.infra_info, "ports": a.ports, "cert_info": a.cert_info,
        }
        for a in assets
    ]
