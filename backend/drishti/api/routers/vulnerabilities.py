from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.core.config import Settings
from drishti.core.models import Asset, CveRecord, Finding, Technology
from drishti.engines.compliance import load_compliance_config, normalize_compliance_tags
from drishti.services.temporal import active_at_scan, resolve_scan_param, validate_completed_scan

router = APIRouter(tags=["vulnerabilities"])


@router.get("/vulnerabilities")
def list_vulnerabilities(
    scan_id: int | None = Query(default=None),
    scan: int | None = Query(default=None),
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sid = resolve_scan_param(scan_id, scan)
    validate_completed_scan(db, sid)
    comp_cfg = load_compliance_config(cfg.cache_dir)

    findings = sorted(active_at_scan(db.query(Finding), Finding, sid), key=lambda a: (-float(a.risk_score or 0.0), a.id))
    asset_map = {a.id: a.fqdn for a in active_at_scan(db.query(Asset), Asset, sid)}
    cve_map = {c.id: c for c in db.query(CveRecord).all()}
    tech_map = {t.id: t for t in active_at_scan(db.query(Technology), Technology, sid)}

    return [
        {
            "id": f.id, "kind": f.kind, "asset": asset_map.get(f.asset_id, ""),
            "technology": f"{tech_map[f.tech_id].product} {tech_map[f.tech_id].version}" if f.tech_id in tech_map else "-",
            "cve_id": f.cve_id, "title": f.title, "verdict": f.verdict,
            "cvss": cve_map[f.cve_id].cvss if f.cve_id in cve_map else None,
            "epss": cve_map[f.cve_id].epss if f.cve_id in cve_map else None,
            "kev": cve_map[f.cve_id].kev if f.cve_id in cve_map else False,
            "severity": f.severity, "risk_score": f.risk_score, "confidence": f.confidence,
            "rationale": f.rationale, "signals": f.signals, "risk_breakdown": f.risk_breakdown,
            "osv_id": (f.signals or {}).get("osv_id"),
            "osv_aliases": (f.signals or {}).get("osv_aliases", []),
            "affected_ranges": (f.signals or {}).get("affected_ranges", []),
            "source_url": (f.signals or {}).get("source_url") or (tech_map[f.tech_id].source_url if f.tech_id in tech_map else None),
            "fingerprint_method": (f.signals or {}).get("fingerprint_method") or (tech_map[f.tech_id].fingerprint_method if f.tech_id in tech_map else None),
            "compliance_tags": normalize_compliance_tags(f.compliance_tags, cfg=comp_cfg),
            "remediation_action": f.remediation_action,
        }
        for f in findings
    ]
