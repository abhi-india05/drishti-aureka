"""Threat Intelligence Foundation API Router (v1.2 WP8)."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.api.schemas import (
    ThreatFeedConfigUpdateRequest,
    ThreatFeedSyncRequest,
    ThreatMatchReviewRequest,
)
from drishti.core.config import Settings
from drishti.core.models import KevEntry
from drishti.services.threat_intel_ingestion import (
    ensure_default_feed_sources,
    serialize_feed_source,
    sync_enabled_feeds,
    sync_feed_source,
    update_feed_source_config,
)
from drishti.services.threat_intel_service import (
    correlate_threat_intelligence,
    get_threat_intel_overview,
    list_feed_runs_payload,
    list_indicators_payload,
    list_threat_matches_payload,
    review_threat_match,
)

router = APIRouter(tags=["threat_intel"])


@router.get("/threat-intel/overview")
def threat_intel_overview(
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return get_threat_intel_overview(db, settings=cfg)


@router.get("/threat-intel/indicators")
def list_threat_indicators(
    indicator_type: str | None = Query(default=None),
    source_name: str | None = Query(default=None),
    status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return list_indicators_payload(
        db,
        settings=cfg,
        indicator_type=indicator_type,
        source_name=source_name,
        status=status,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/threat-intel/kev")
def list_kev_entries(
    search: str | None = Query(default=None),
    ransomware_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    q = db.query(KevEntry)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(
            (KevEntry.cve_id.ilike(term))
            | (KevEntry.vendor.ilike(term))
            | (KevEntry.product.ilike(term))
            | (KevEntry.vulnerability_name.ilike(term))
        )
    if ransomware_only:
        q = q.filter(KevEntry.known_ransomware_use.ilike("known"))
    total = q.count()
    rows = q.order_by(KevEntry.date_added.desc(), KevEntry.cve_id.asc()).offset(offset).limit(limit).all()
    return {
        "items": [
            {
                "cve_id": k.cve_id,
                "vendor": k.vendor,
                "product": k.product,
                "vulnerability_name": k.vulnerability_name,
                "short_description": k.short_description,
                "date_added": k.date_added,
                "due_date": k.due_date,
                "known_ransomware_use": k.known_ransomware_use,
                "required_action": k.required_action,
                "source_name": k.source_name,
                "is_synthetic_fixture": bool(k.is_synthetic_fixture),
                "source_updated_at": k.source_updated_at.isoformat() if k.source_updated_at else None,
                "ingested_at": k.ingested_at.isoformat() if k.ingested_at else None,
            }
            for k in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/threat-intel/matches")
def list_threat_matches(
    disposition: str | None = Query(default=None),
    match_category: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return list_threat_matches_payload(
        db,
        disposition=disposition,
        match_category=match_category,
        status=status,
        limit=limit,
        offset=offset,
    )


@router.patch("/threat-intel/matches/{match_id}/review")
def patch_threat_match_review(
    match_id: int,
    req: ThreatMatchReviewRequest,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("analyst"),
):
    actor = principal.actor_override if principal.actor_override else (req.reviewer.strip() or "analyst")
    return review_threat_match(
        db,
        match_id,
        disposition=req.disposition,
        reason=req.reason,
        notes=req.notes,
        actor=actor,
    )


@router.get("/threat-intel/feeds")
def list_threat_feeds(
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    sources = ensure_default_feed_sources(db, cfg)
    return [serialize_feed_source(s, stale_hours=cfg.threat_intel_stale_hours) for s in sources]


@router.get("/threat-intel/feeds/runs")
def list_threat_feed_runs(
    source_key: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return list_feed_runs_payload(db, source_key=source_key, limit=limit)


@router.post("/threat-intel/feeds/sync")
def trigger_threat_feed_sync(
    req: ThreatFeedSyncRequest = ThreatFeedSyncRequest(),
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    principal: AuthenticatedPrincipal = require_role("admin"),
):
    actor = principal.principal
    if req.source_key:
        runs = [sync_feed_source(db, req.source_key, settings=cfg, trigger_mode="manual", actor=actor)]
    else:
        runs = sync_enabled_feeds(db, settings=cfg, trigger_mode="manual", actor=actor)
    correlation = correlate_threat_intelligence(db, settings=cfg) if req.correlate else None
    return {"runs": runs, "correlation": correlation}


@router.patch("/threat-intel/feeds/{source_key}")
def patch_threat_feed_config(
    source_key: str,
    req: ThreatFeedConfigUpdateRequest,
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    principal: AuthenticatedPrincipal = require_role("admin"),
):
    return update_feed_source_config(
        db,
        source_key,
        settings=cfg,
        enabled=req.enabled,
        sync_interval_minutes=req.sync_interval_minutes,
        actor=principal.principal,
    )


@router.post("/threat-intel/correlate")
def trigger_threat_correlation(
    scan_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("analyst"),
):
    return correlate_threat_intelligence(db, settings=cfg, scan_id=scan_id)
