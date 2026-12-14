from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, scope_org_and_domains
from drishti.core.models import ApiEndpoint, Asset, Dependency, Finding, Technology
from drishti.engines.graph_risk import build_attack_surface_graph, compute_vendor_blast_radius
from drishti.services.temporal import (
    active_at_scan,
    resolve_scan_param,
    third_parties_at_scan,
    validate_completed_scan,
)

router = APIRouter(tags=["third_parties"])


@router.get("/third-parties")
def list_third_parties(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sid = resolve_scan_param(scan_id, scan)
    validate_completed_scan(db, sid)
    deps = active_at_scan(db.query(Dependency), Dependency, sid)
    asset_map = {a.id: a.fqdn for a in active_at_scan(db.query(Asset), Asset, sid)}
    tps, snap_avail = third_parties_at_scan(db, sid, deps)

    res = []
    for t in tps:
        t_deps = [d for d in deps if d.third_party_id == t.id]
        res.append({
            "id": t.id, "name": t.name, "category": t.category,
            "sensitivity": t.sensitivity, "criticality": t.criticality, "risk_score": t.risk_score,
            "historical_snapshot_available": snap_avail,
            "dependencies": [
                {"id": d.id, "asset": asset_map.get(d.asset_id, ""), "kind": d.kind, "detail": d.detail, "has_sri": d.has_sri, "confidence": d.confidence}
                for d in t_deps
            ],
        })
    return res


@router.get("/third-parties/{vendor_id}/blast-radius")
def vendor_blast_radius(
    vendor_id: int,
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sid = resolve_scan_param(scan_id, scan)
    validate_completed_scan(db, sid)
    assets = active_at_scan(db.query(Asset), Asset, sid)
    techs = active_at_scan(db.query(Technology), Technology, sid)
    findings = active_at_scan(db.query(Finding), Finding, sid)
    apis = active_at_scan(db.query(ApiEndpoint), ApiEndpoint, sid)
    deps = active_at_scan(db.query(Dependency), Dependency, sid)
    tps, _ = third_parties_at_scan(db, sid, deps)
    org_name, _ = scope_org_and_domains()
    G, _ = build_attack_surface_graph(org_name, assets, techs, findings, apis, tps, deps, [])
    res = compute_vendor_blast_radius(G, vendor_id, assets, findings)
    res["scan_id"] = sid
    return res
