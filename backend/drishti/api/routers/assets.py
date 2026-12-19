from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.core.models import Asset, ChangeEvent, Dependency, EntityObservation, Finding, SbomComponent, Scan, ThirdParty, ThreatMatch
from drishti.services.temporal import active_at_scan, resolve_scan_param, validate_completed_scan

router = APIRouter(tags=["assets"])


def _classify_asset_ownership(a: Asset) -> dict:
    if a.analyst_label == "confirmed" or (a.in_inventory and not a.is_shadow):
        return {"category": "confirmed_org", "label": "Confirmed Organisational Asset"}
    if a.is_shadow:
        return {"category": "shadow_it", "label": "Shadow IT Indicator (Probable Organisational)"}
    if float(a.attribution_score or 0.0) >= 0.65:
        return {"category": "probable_org", "label": "Probable Organisational Asset"}
    if not a.ip and any("CNAME" in str(r.get("rtype", "")).upper() for r in (a.dns_records or [])):
        return {"category": "vendor_managed", "label": "Vendor-Managed / CNAME Alias"}
    return {"category": "unattributed", "label": "Unknown / Unattributed Asset"}


@router.get("/assets")
def list_assets(scan_id: int | None = Query(default=None), scan: int | None = Query(default=None), db: Session = Depends(get_db), _principal: AuthenticatedPrincipal = require_role("viewer")):
    sid = resolve_scan_param(scan_id, scan)
    validate_completed_scan(db, sid)
    assets = sorted(active_at_scan(db.query(Asset), Asset, sid), key=lambda a: (-int(a.criticality or 0), a.id))
    return [
        {
            "id": a.id, "fqdn": a.fqdn, "ip": a.ip, "env": a.env, "env_conf": a.env_conf,
            "in_inventory": a.in_inventory, "is_shadow": a.is_shadow,
            "ownership_classification": _classify_asset_ownership(a),
            "attribution_score": a.attribution_score, "attribution_expl": a.attribution_expl,
            "attribution_model_version": a.attribution_model_version or "synthetic-baseline",
            "analyst_label": a.analyst_label, "criticality": a.criticality, "journeys": a.journeys,
            "infra_info": a.infra_info, "ports": a.ports, "cert_info": a.cert_info,
        }
        for a in assets
    ]


@router.get("/assets/{asset_id}/history")
def get_asset_history(asset_id: int, db: Session = Depends(get_db), _principal: AuthenticatedPrincipal = require_role("viewer")):
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset #{asset_id} not found.")
    obs_rows = db.query(EntityObservation).filter_by(entity_type="asset", entity_id=asset.id).order_by(EntityObservation.scan_id.asc()).all()
    scan_map = {s.id: s for s in db.query(Scan).all()}
    timeline = [
        {
            "scan_id": o.scan_id,
            "timestamp": (scan_map[o.scan_id].finished_at or scan_map[o.scan_id].started_at).isoformat() if o.scan_id in scan_map and (scan_map[o.scan_id].finished_at or scan_map[o.scan_id].started_at) else None,
            "ip": (o.snapshot or {}).get("ip"), "env": (o.snapshot or {}).get("env"),
            "is_shadow": bool((o.snapshot or {}).get("is_shadow", False)),
            "ports_count": len((o.snapshot or {}).get("ports") or []),
            "cert_fingerprint": ((o.snapshot or {}).get("cert_info") or {}).get("fingerprint"),
            "attribution_score": (o.snapshot or {}).get("attribution_score"),
        }
        for o in obs_rows
    ]
    changes = db.query(ChangeEvent).filter(ChangeEvent.entity_key.ilike(f"{asset.fqdn}%")).order_by(ChangeEvent.id.desc()).limit(50).all()
    findings = db.query(Finding).filter_by(asset_id=asset.id).order_by(Finding.risk_score.desc()).all()
    deps = db.query(Dependency).filter_by(asset_id=asset.id, status="active").all()
    tp_ids = {d.third_party_id for d in deps}
    vendors = db.query(ThirdParty).filter(ThirdParty.id.in_(tp_ids)).all() if tp_ids else []
    sbom_comps = db.query(SbomComponent).filter_by(asset_id=asset.id).order_by(SbomComponent.risk_score.desc()).all()
    ti_matches = db.query(ThreatMatch).filter_by(asset_id=asset.id).order_by(ThreatMatch.business_relevance_score.desc()).all()
    return {
        "asset": {
            "id": asset.id, "fqdn": asset.fqdn, "ip": asset.ip, "env": asset.env, "status": asset.status,
            "in_inventory": asset.in_inventory, "is_shadow": asset.is_shadow,
            "ownership_classification": _classify_asset_ownership(asset),
            "attribution_score": asset.attribution_score, "attribution_expl": asset.attribution_expl,
            "criticality": asset.criticality, "journeys": asset.journeys or [],
            "first_seen_scan": asset.first_seen_scan, "last_seen_scan": asset.last_seen_scan,
        },
        "timeline": timeline,
        "changes": [{"id": c.id, "scan_id": c.scan_id, "entity_type": c.entity_type, "event_type": c.event_type, "significance": c.significance, "risk_delta": c.risk_delta, "diff": c.diff or {}} for c in changes],
        "findings": [{"id": f.id, "kind": f.kind, "title": f.title, "cve_id": f.cve_id, "severity": f.severity, "verdict": f.verdict, "risk_score": f.risk_score, "status": f.status} for f in findings],
        "vendors": [{"id": v.id, "name": v.name, "category": v.category, "risk_score": v.risk_score} for v in vendors],
        "sbom_components": [{"id": sc.id, "name": sc.name, "version": sc.version, "depth": sc.dependency_depth, "vuln_ids": sc.vuln_ids, "risk_score": sc.risk_score} for sc in sbom_comps],
        "threat_matches": [{"id": m.id, "match_category": m.match_category, "source_name": m.source_name, "disposition": m.disposition, "business_relevance_score": m.business_relevance_score} for m in ti_matches],
    }
