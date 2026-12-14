from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.core.models import Asset
from drishti.services.temporal import active_at_scan, resolve_scan_param, validate_completed_scan

router = APIRouter(tags=["infrastructure"])


@router.get("/infrastructure")
def list_infrastructure(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sid = resolve_scan_param(scan_id, scan)
    validate_completed_scan(db, sid)
    assets = sorted(active_at_scan(db.query(Asset), Asset, sid), key=lambda a: (a.fqdn or "", a.id))
    return [
        {
            "asset_id": a.id,
            "fqdn": a.fqdn,
            "env": a.env,
            "ip": a.ip,
            "asn": (a.infra_info or {}).get("asn", "unknown"),
            "as_org": (a.infra_info or {}).get("as_org", "unknown"),
            "cloud": (a.infra_info or {}).get("cloud", "none"),
            "cdn_waf": (a.infra_info or {}).get("cdn_waf", "none"),
            "dns_provider": (a.infra_info or {}).get("dns_provider", "unknown"),
            "ports": a.ports or [],
            "tls": a.cert_info or {},
            "dns_records": a.dns_records or [],
        }
        for a in assets
    ]
