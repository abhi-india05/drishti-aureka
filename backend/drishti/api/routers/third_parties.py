from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings, scope_org_and_domains
from drishti.core.config import Settings
from drishti.core.models import (
    ApiEndpoint, Asset, Dependency, EntityObservation, Finding, Scan, Technology, ThirdParty,
)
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
    assets = active_at_scan(db.query(Asset), Asset, sid)
    deps = active_at_scan(db.query(Dependency), Dependency, sid)
    findings = active_at_scan(db.query(Finding), Finding, sid)
    asset_by_id = {a.id: a for a in assets}
    tps, snap_avail = third_parties_at_scan(db, sid, deps)

    # Map actionable JS/OSV findings per asset for supply-chain correlation
    js_vuln_by_asset: dict[int, int] = {}
    for f in findings:
        if f.verdict not in ("Applicable", "Likely"):
            continue
        if f.kind == "js_vuln" or (f.signals or {}).get("osv_id"):
            js_vuln_by_asset[f.asset_id] = js_vuln_by_asset.get(f.asset_id, 0) + 1

    res = []
    for t in tps:
        t_deps = [d for d in deps if d.third_party_id == t.id]
        aff_asset_ids = {d.asset_id for d in t_deps if d.asset_id in asset_by_id}
        aff_journeys = sorted({j for aid in aff_asset_ids for j in (asset_by_id[aid].journeys or [])})
        missing_sri_count = sum(1 for d in t_deps if d.kind == "script" and d.has_sri is False)
        js_vuln_count = sum(js_vuln_by_asset.get(aid, 0) for aid in aff_asset_ids)
        dangling_count = sum(
            1 for d in t_deps if d.kind == "cname" and asset_by_id.get(d.asset_id) and not asset_by_id[d.asset_id].ip
        )

        rationale_parts = [
            f"Data sensitivity {t.sensitivity}/5",
            f"criticality {t.criticality}/5",
            f"{len(aff_asset_ids)} affected asset(s)",
        ]
        if missing_sri_count:
            rationale_parts.append(f"{missing_sri_count} script(s) missing SRI")
        if dangling_count:
            rationale_parts.append(f"{dangling_count} dangling CNAME(s)")
        if js_vuln_count:
            rationale_parts.append(f"{js_vuln_count} vulnerable JS finding(s) on linked assets")

        res.append({
            "id": t.id, "name": t.name, "category": t.category,
            "sensitivity": t.sensitivity, "criticality": t.criticality, "risk_score": t.risk_score,
            "historical_snapshot_available": snap_avail,
            "affected_journeys": aff_journeys,
            "missing_sri_count": missing_sri_count,
            "js_vuln_count": js_vuln_count,
            "risk_rationale": "; ".join(rationale_parts) + ".",
            "dependencies": [
                {
                    "id": d.id,
                    "asset": asset_by_id[d.asset_id].fqdn if d.asset_id in asset_by_id else "",
                    "kind": d.kind,
                    "detail": d.detail,
                    "has_sri": d.has_sri,
                    "confidence": d.confidence,
                }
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
    cfg: Settings = Depends(get_request_settings),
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
    org_name, _ = scope_org_and_domains(settings=cfg)
    G, _ = build_attack_surface_graph(org_name, assets, techs, findings, apis, tps, deps, [])
    res = compute_vendor_blast_radius(G, vendor_id, assets, findings)
    res["scan_id"] = sid
    return res


@router.get("/third-parties/{vendor_id}/history")
def vendor_risk_history(
    vendor_id: int,
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    """Returns historical risk score & dependency counts for a vendor across completed scans."""
    vendor = db.get(ThirdParty, vendor_id)
    if vendor is None:
        raise HTTPException(status_code=404, detail=f"Third-party vendor #{vendor_id} not found.")

    completed_scans = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.asc()).all()
    tp_obs = {
        o.scan_id: (o.snapshot or {})
        for o in db.query(EntityObservation)
        .filter_by(entity_type="third_party", entity_id=vendor_id)
        .all()
    }
    dep_obs_by_scan: dict[int, list[dict]] = {}
    for o in db.query(EntityObservation).filter_by(entity_type="dependency").all():
        snap = o.snapshot or {}
        if snap.get("third_party_id") == vendor_id:
            dep_obs_by_scan.setdefault(o.scan_id, []).append(snap)

    points = []
    for s in completed_scans:
        snap = tp_obs.get(s.id)
        deps_in_scan = dep_obs_by_scan.get(s.id, [])
        if snap is None and not deps_in_scan:
            continue
        points.append({
            "scan_id": s.id,
            "timestamp": (s.finished_at or s.started_at).isoformat() if (s.finished_at or s.started_at) else None,
            "risk_score": float(snap.get("risk_score")) if snap and snap.get("risk_score") is not None else float(vendor.risk_score or 0.0),
            "snapshot_recorded": snap is not None,
            "dependency_count": len(deps_in_scan),
            "missing_sri_count": sum(1 for d in deps_in_scan if d.get("kind") == "script" and d.get("has_sri") is False),
        })

    return {
        "vendor_id": vendor.id,
        "name": vendor.name,
        "category": vendor.category,
        "current_risk_score": float(vendor.risk_score or 0.0),
        "history": points,
    }
