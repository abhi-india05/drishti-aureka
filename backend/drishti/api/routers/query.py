from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.api.schemas import NaturalLanguageQueryRequest
from drishti.core.models import (
    ApiEndpoint, Asset, ChangeEvent, Dependency, Finding, LookalikeDomain, SbomComponent, Scan, Technology, ThirdParty, ThreatMatch,
)
from drishti.engines.nl_query import (
    QueryValidationError,
    execute_validated_query,
    get_query_schema_description,
    parse_nl_to_structured_query,
)
from drishti.services.lookalike_service import serialize_lookalike
from drishti.services.scheduler_service import compare_scans_payload
from drishti.services.temporal import (
    active_at_scan,
    resolve_scan_param,
    third_parties_at_scan,
    validate_completed_scan,
)

router = APIRouter(tags=["query"])


@router.get("/query/schema")
def query_schema(_principal: AuthenticatedPrincipal = require_role("viewer")):
    return get_query_schema_description()


@router.post("/query")
def run_natural_language_query(
    req: NaturalLanguageQueryRequest,
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    try:
        parsed = parse_nl_to_structured_query(req.question, limit=req.limit)
    except QueryValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"error_code": exc.error_code, "message": str(exc), "suggestions": exc.suggestions},
        )

    if parsed.query_mode == "compare":
        assert parsed.compare_scan_a is not None and parsed.compare_scan_b is not None
        comparison = compare_scans_payload(db, scan_a_id=parsed.compare_scan_a, scan_b_id=parsed.compare_scan_b)
        return {
            "question": req.question,
            "query_mode": "compare",
            "parser_mode": "deterministic_keyword_dsl",
            "llm_used": False,
            "scan_id": parsed.compare_scan_b,
            "parsed_query": parsed.model_dump(),
            "explanation": (
                f"Compared completed Scan #{parsed.compare_scan_a} vs Scan #{parsed.compare_scan_b} "
                f"(risk delta {comparison['risk_delta']:+.1f}, "
                f"+{len(comparison['assets_added'])}/-{len(comparison['assets_removed'])} assets)."
            ),
            "comparison": comparison,
            "total_matched": 1,
            "items": [comparison],
        }

    requested_sid = resolve_scan_param(req.scan_id, req.scan)
    if requested_sid is not None and parsed.target_scan_id is not None and requested_sid != parsed.target_scan_id:
        raise HTTPException(
            status_code=422,
            detail={
                "error_code": "conflicting_scan_scope",
                "message": f"Question references scan #{parsed.target_scan_id} but request parameter specified scan #{requested_sid}.",
                "suggestions": ["Specify the scan in either the question or the scan selector, not conflicting values."],
            },
        )
    effective_requested = requested_sid if requested_sid is not None else parsed.target_scan_id

    if effective_requested is not None:
        target = validate_completed_scan(db, effective_requested)
        sid = target.id if target else None
    else:
        latest = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).first()
        sid = latest.id if latest else None

    assets = active_at_scan(db.query(Asset), Asset, sid)
    asset_map = {a.id: a for a in assets}

    if parsed.entity == "asset":
        records = [
            {"id": a.id, "fqdn": a.fqdn, "ip": a.ip, "env": a.env, "is_shadow": bool(a.is_shadow), "in_inventory": bool(a.in_inventory), "criticality": int(a.criticality or 0), "attribution_score": float(a.attribution_score or 0.0)}
            for a in assets
        ]
    elif parsed.entity == "finding":
        findings = active_at_scan(db.query(Finding), Finding, sid)
        records = [
            {"id": f.id, "kind": f.kind, "title": f.title, "cve_id": f.cve_id, "verdict": f.verdict, "severity": f.severity, "risk_score": float(f.risk_score or 0.0), "confidence": float(f.confidence or 0.0), "asset": asset_map[f.asset_id].fqdn if f.asset_id in asset_map else "", "osv_id": (f.signals or {}).get("osv_id")}
            for f in findings
        ]
    elif parsed.entity == "api":
        apis = active_at_scan(db.query(ApiEndpoint), ApiEndpoint, sid)
        records = [
            {"id": x.id, "asset": asset_map[x.asset_id].fqdn if x.asset_id in asset_map else "", "env": asset_map[x.asset_id].env if x.asset_id in asset_map else "Unknown", "api_type": x.api_type, "base_url": x.base_url, "auth_type": x.auth_type, "documented": bool(x.documented), "risk_score": float(x.risk_score or 0.0), "confidence": float(x.confidence or 0.0)}
            for x in apis
        ]
    elif parsed.entity == "technology":
        techs = active_at_scan(db.query(Technology), Technology, sid)
        records = [
            {"id": t.id, "asset": asset_map[t.asset_id].fqdn if t.asset_id in asset_map else "", "product": t.product, "vendor": t.vendor, "version": t.version, "upstream_version": t.upstream_version, "category": t.category, "confidence": float(t.confidence or 0.0), "fingerprint_method": t.fingerprint_method}
            for t in techs
        ]
    elif parsed.entity == "third_party":
        deps = active_at_scan(db.query(Dependency), Dependency, sid)
        tps, _ = third_parties_at_scan(db, sid, deps)
        records = [
            {"id": t.id, "name": t.name, "category": t.category, "sensitivity": int(t.sensitivity or 0), "criticality": int(t.criticality or 0), "risk_score": float(t.risk_score or 0.0)}
            for t in tps
        ]
    elif parsed.entity == "change":
        q_ch = db.query(ChangeEvent)
        if sid is not None:
            q_ch = q_ch.filter(ChangeEvent.scan_id == sid)
        records = [
            {"id": c.id, "scan_id": c.scan_id, "entity_type": c.entity_type, "entity_key": c.entity_key, "event_type": c.event_type, "significance": c.significance, "risk_delta": float(c.risk_delta or 0.0), "diff": c.diff or {}}
            for c in q_ch.order_by(ChangeEvent.id.desc()).all()
        ]
    elif parsed.entity == 'sbom_component':
        vmap = {v.id: v.name for v in db.query(ThirdParty).all()}
        amap = {a.id: a.fqdn for a in db.query(Asset).all()}
        records = [{'id': sc.id, 'name': sc.name, 'version': sc.version, 'ecosystem': sc.ecosystem, 'dependency_depth': sc.dependency_depth, 'license_id': sc.license_id, 'license_policy_risk': sc.license_policy_risk, 'is_typosquat_suspect': bool(sc.is_typosquat_suspect), 'has_vulns': bool(sc.vuln_ids), 'vuln_ids': sc.vuln_ids, 'risk_score': float(sc.risk_score or 0.0), 'asset': amap.get(sc.asset_id, '') if sc.asset_id else '', 'vendor': vmap.get(sc.third_party_id, '') if sc.third_party_id else ''} for sc in db.query(SbomComponent).order_by(SbomComponent.risk_score.desc()).all()]
    elif parsed.entity == 'threat_match':
        vmap = {v.id: v.name for v in db.query(ThirdParty).all()}
        amap = {a.id: a.fqdn for a in db.query(Asset).all()}
        records = [{'id': tm.id, 'match_category': tm.match_category, 'source_name': tm.source_name, 'disposition': tm.disposition, 'freshness_status': tm.freshness_status, 'business_relevance_score': float(tm.business_relevance_score or 0.0), 'asset': amap.get(tm.asset_id, '') if tm.asset_id else '', 'vendor': vmap.get(tm.third_party_id, '') if tm.third_party_id else '', 'kev_cve_id': tm.kev_cve_id or '', 'explanation': tm.explanation} for tm in db.query(ThreatMatch).filter(ThreatMatch.status == 'active').order_by(ThreatMatch.business_relevance_score.desc()).all()]
    else:
        q_ll = db.query(LookalikeDomain)
        if sid is not None:
            q_ll = q_ll.filter((LookalikeDomain.first_seen_scan.is_(None)) | (LookalikeDomain.first_seen_scan <= sid))
        records = [serialize_lookalike(r) for r in q_ll.order_by(LookalikeDomain.confidence.desc()).all()]

    try:
        items, explanation = execute_validated_query(parsed, records)
    except QueryValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"error_code": exc.error_code, "message": str(exc), "suggestions": exc.suggestions},
        )

    return {
        "question": req.question,
        "query_mode": "filter",
        "parser_mode": "deterministic_keyword_dsl",
        "scan_id": sid,
        "llm_used": False,
        "parsed_query": parsed.model_dump(),
        "explanation": explanation,
        "total_matched": len(items),
        "items": items,
    }
