from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.core.models import Asset, Technology
from drishti.services.temporal import active_at_scan, resolve_scan_param, validate_completed_scan

router = APIRouter(tags=["technologies"])


@router.get("/technologies")
def list_technologies(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sid = resolve_scan_param(scan_id, scan)
    validate_completed_scan(db, sid)
    techs = sorted(active_at_scan(db.query(Technology), Technology, sid), key=lambda t: (t.product or "", t.id))
    asset_map = {a.id: a.fqdn for a in active_at_scan(db.query(Asset), Asset, sid)}
    return [
        {
            "id": t.id,
            "asset_id": t.asset_id,
            "asset": asset_map.get(t.asset_id, ""),
            "product": t.product,
            "vendor": t.vendor,
            "version": t.version,
            "upstream_version": t.upstream_version,
            "distro": t.distro,
            "distro_pkg_rev": t.distro_pkg_rev,
            "cpe": t.cpe,
            "category": t.category,
            "confidence": t.confidence,
            "source_url": t.source_url,
            "fingerprint_method": t.fingerprint_method,
        }
        for t in techs
    ]
