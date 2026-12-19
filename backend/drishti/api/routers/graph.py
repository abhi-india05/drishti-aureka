from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings, scope_org_and_domains
from drishti.core.config import Settings
from drishti.core.models import (
    ApiEndpoint, Asset, AttackPath, Dependency, EntityObservation, Finding, SbomComponent, Scan, Technology, ThreatMatch,
)
from drishti.engines.graph_risk import build_attack_surface_graph
from drishti.services.temporal import (
    active_at_scan, resolve_scan_param, third_parties_at_scan, validate_completed_scan,
)

router = APIRouter(tags=["graph"])


@router.get("/graph")
def get_graph(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    requested_sid = resolve_scan_param(scan_id, scan)
    completed_scans = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).all()
    if requested_sid is not None:
        target = validate_completed_scan(db, requested_sid)
        sid = target.id if target else None
    else:
        sid = completed_scans[0].id if completed_scans else None

    assets = active_at_scan(db.query(Asset), Asset, sid)
    techs = active_at_scan(db.query(Technology), Technology, sid)
    findings = active_at_scan(db.query(Finding), Finding, sid)
    apis = active_at_scan(db.query(ApiEndpoint), ApiEndpoint, sid)
    deps = active_at_scan(db.query(Dependency), Dependency, sid)
    tps, tp_hist_avail = third_parties_at_scan(db, sid, deps)
    paths = db.query(AttackPath).filter(AttackPath.scan_id == sid).all() if sid else []
    has_obs = bool(sid and db.query(EntityObservation.id).filter_by(scan_id=sid).first() is not None)
    org_name, _ = scope_org_and_domains(settings=cfg)

    ti_matches = db.query(ThreatMatch).filter(ThreatMatch.status == 'active').all()
    sbom_comps = db.query(SbomComponent).all()
    _, cy = build_attack_surface_graph(org_name, assets, techs, findings, apis, tps, deps, paths, threat_matches=ti_matches, sbom_components=sbom_comps)
    return {
        "scan_id": sid,
        "historical_data_available": has_obs,
        "third_party_snapshot_available": tp_hist_avail,
        "graph": cy,
        "attack_paths": [
            {
                "id": p.id, "pattern": p.pattern, "title": p.title,
                "nodes": p.nodes, "score": p.score, "narrative": p.narrative,
            }
            for p in paths
        ],
    }
