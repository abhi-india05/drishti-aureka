from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.api.schemas import API_SORT_FIELDS, SORT_DIRECTIONS
from drishti.core.models import ApiEndpoint, Asset
from drishti.services.temporal import active_at_scan, resolve_scan_param, validate_completed_scan

router = APIRouter(tags=["apis"])


@router.get("/apis")
def list_apis(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    sort_by: API_SORT_FIELDS = Query(default="risk_score"),
    sort_dir: SORT_DIRECTIONS = Query(default="desc"),
    env: str | None = Query(default=None),
    auth_type: str | None = Query(default=None),
    api_type: str | None = Query(default=None),
    documented: bool | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sid = resolve_scan_param(scan_id, scan)
    validate_completed_scan(db, sid)
    apis = active_at_scan(db.query(ApiEndpoint), ApiEndpoint, sid)
    asset_map = {a.id: a for a in active_at_scan(db.query(Asset), Asset, sid)}

    rows = [
        {
            "id": x.id,
            "asset": asset_map[x.asset_id].fqdn if x.asset_id in asset_map else "",
            "env": asset_map[x.asset_id].env if x.asset_id in asset_map else "Unknown",
            "api_type": x.api_type,
            "base_url": x.base_url,
            "version": x.version,
            "docs_url": x.docs_url,
            "auth_type": x.auth_type,
            "exposure": x.exposure,
            "documented": bool(x.documented),
            "endpoints": x.endpoints,
            "risk_score": float(x.risk_score or 0.0),
            "confidence": float(x.confidence or 0.0),
        }
        for x in apis
    ]

    if env:
        env_norm = env.strip().lower()
        rows = [r for r in rows if str(r["env"]).lower() == env_norm]
    if auth_type:
        auth_norm = auth_type.strip().lower()
        rows = [r for r in rows if str(r["auth_type"]).lower() == auth_norm]
    if api_type:
        type_norm = api_type.strip().lower()
        rows = [r for r in rows if str(r["api_type"]).lower() == type_norm]
    if documented is not None:
        rows = [r for r in rows if r["documented"] is documented]

    rows.sort(key=lambda r: (-r["risk_score"], r["id"]))
    key_extractors = {
        "risk_score": lambda r: r["risk_score"],
        "auth_type": lambda r: str(r["auth_type"]).lower(),
        "env": lambda r: str(r["env"]).lower(),
        "api_type": lambda r: str(r["api_type"]).lower(),
        "documented": lambda r: 1 if r["documented"] else 0,
        "confidence": lambda r: r["confidence"],
    }
    rows.sort(key=key_extractors[sort_by], reverse=(sort_dir == "desc"))
    return rows
