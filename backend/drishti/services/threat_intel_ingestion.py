"""Controlled Threat Intelligence Feed Ingestion, Freshness & Expiry Service (v1.2 WP3)."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.config import Settings
from drishti.core.models import (
    CveRecord,
    KevEntry,
    ThreatFeedRun,
    ThreatFeedSource,
    ThreatIndicator,
    ThreatMatch,
)
from drishti.engines.threat_intel_ioc import (
    IocValidationError,
    normalize_cve_id,
    normalize_indicator,
    normalize_severity,
    normalize_source_confidence,
    parse_optional_timestamp,
    sanitize_metadata,
)
from drishti.engines.threat_intel_scoring import compute_feed_freshness
from drishti.services.threat_intel_adapters import ADAPTER_REGISTRY, FeedTransportError

logger = logging.getLogger(__name__)


def ensure_default_feed_sources(db: Session, settings: Settings) -> list[ThreatFeedSource]:
    """Idempotently seeds configured threat-intelligence feed sources."""
    existing = {s.source_key: s for s in db.query(ThreatFeedSource).all()}
    enabled_defaults = {k.strip().lower() for k in (settings.threat_intel_enabled_sources or ())}
    created = False

    for key, adapter in ADAPTER_REGISTRY.items():
        if key not in existing:
            is_en = key in enabled_defaults and (adapter.is_synthetic_fixture or settings.threat_intel_live_enabled)
            row = ThreatFeedSource(
                source_key=adapter.source_key,
                name=adapter.name,
                adapter_type=adapter.adapter_type,
                is_synthetic_fixture=adapter.is_synthetic_fixture,
                enabled=is_en,
                source_url=adapter.source_url,
                provenance_note=adapter.provenance_note,
                sync_interval_minutes=settings.threat_intel_sync_interval_minutes,
                status="never_synced" if is_en else "disabled",
            )
            db.add(row)
            created = True
    if created:
        db.commit()
    return db.query(ThreatFeedSource).order_by(ThreatFeedSource.id.asc()).all()


def serialize_feed_source(row: ThreatFeedSource, *, stale_hours: int = 48) -> dict:
    fresh = compute_feed_freshness(last_success_at=row.last_success_at, stale_hours=stale_hours)
    return {
        "id": row.id,
        "source_key": row.source_key,
        "name": row.name,
        "adapter_type": row.adapter_type,
        "is_synthetic_fixture": bool(row.is_synthetic_fixture),
        "enabled": bool(row.enabled),
        "source_url": row.source_url,
        "provenance_note": row.provenance_note,
        "sync_interval_minutes": row.sync_interval_minutes,
        "status": row.status,
        "freshness_status": fresh["freshness_status"],
        "age_hours": fresh["age_hours"],
        "last_attempt_at": row.last_attempt_at.isoformat() if row.last_attempt_at else None,
        "last_success_at": row.last_success_at.isoformat() if row.last_success_at else None,
        "last_source_updated_at": row.last_source_updated_at.isoformat() if row.last_source_updated_at else None,
        "last_error": row.last_error or "",
        "last_counts": {
            "received": row.last_received_count,
            "accepted": row.last_accepted_count,
            "rejected": row.last_rejected_count,
            "updated": row.last_updated_count,
        },
    }


def serialize_feed_run(run: ThreatFeedRun) -> dict:
    return {
        "id": run.id,
        "source_key": run.source_key,
        "trigger_mode": run.trigger_mode,
        "actor": run.actor,
        "status": run.status,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "records_received": run.records_received,
        "records_accepted": run.records_accepted,
        "records_rejected": run.records_rejected,
        "records_updated": run.records_updated,
        "error_summary": run.error_summary or "",
    }


def expire_stale_indicators(db: Session, *, now: datetime | None = None) -> int:
    """Transitions active indicators past ``expires_at`` to status='expired' and updates linked matches."""
    ts = now or datetime.now(timezone.utc)
    active_with_exp = (
        db.query(ThreatIndicator)
        .filter(ThreatIndicator.status == "active", ThreatIndicator.expires_at.isnot(None))
        .all()
    )
    expired_ids: list[int] = []
    for ind in active_with_exp:
        exp = ind.expires_at
        if exp is None:
            continue
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= ts:
            ind.status = "expired"
            expired_ids.append(ind.id)

    if expired_ids:
        db.query(ThreatMatch).filter(
            ThreatMatch.indicator_id.in_(expired_ids),
            ThreatMatch.status == "active",
        ).update({ThreatMatch.status: "expired", ThreatMatch.freshness_status: "expired"}, synchronize_session=False)
        db.commit()
    return len(expired_ids)


def _ingest_ioc_records(
    db: Session,
    *,
    source_key: str,
    is_synthetic_fixture: bool,
    source_updated_at: datetime | None,
    raw_records: list[dict],
    now: datetime,
) -> tuple[int, int, int]:
    accepted = 0
    rejected = 0
    updated = 0

    for rec in raw_records:
        if not isinstance(rec, dict):
            rejected += 1
            continue
        raw_type = rec.get("indicator_type") or rec.get("type") or ""
        raw_val = rec.get("value") or rec.get("indicator") or ""
        try:
            norm_type, norm_val = normalize_indicator(str(raw_type), str(raw_val))
        except IocValidationError:
            rejected += 1
            continue

        first_seen = parse_optional_timestamp(rec.get("first_seen")) or now
        last_seen = parse_optional_timestamp(rec.get("last_seen")) or first_seen
        expires_at = parse_optional_timestamp(rec.get("expires_at"))
        src_conf = normalize_source_confidence(rec.get("source_confidence"))
        sev = normalize_severity(rec.get("severity"))
        tags = rec.get("threat_tags") if isinstance(rec.get("threat_tags"), list) else []
        clean_tags = sorted({str(t).strip().lower()[:48] for t in tags if str(t).strip()})[:15]
        category = str(rec.get("threat_category") or "unspecified").strip()[:128] or "unspecified"
        src_ref = str(rec.get("source_reference") or "").strip()[:512]
        src_rec_id = str(rec.get("source_record_id") or "").strip()[:128]
        meta = sanitize_metadata(rec.get("metadata") if isinstance(rec.get("metadata"), dict) else None)
        if is_synthetic_fixture:
            meta["synthetic_fixture"] = True

        status = "expired" if (expires_at is not None and expires_at <= now) else "active"

        existing = (
            db.query(ThreatIndicator)
            .filter_by(source_name=source_key, indicator_type=norm_type, normalized_value=norm_val)
            .first()
        )
        if existing is None:
            db.add(
                ThreatIndicator(
                    indicator_type=norm_type,
                    normalized_value=norm_val,
                    original_value=str(raw_val).strip()[:512],
                    source_name=source_key,
                    source_record_id=src_rec_id,
                    is_synthetic_fixture=is_synthetic_fixture,
                    threat_category=category,
                    threat_tags=clean_tags,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    source_published_at=source_updated_at,
                    ingested_at=now,
                    expires_at=expires_at,
                    source_confidence=src_conf,
                    severity=sev,
                    source_reference=src_ref,
                    raw_metadata=meta,
                    status=status,
                )
            )
            accepted += 1
        else:
            existing.last_seen = last_seen
            existing.ingested_at = now
            existing.source_published_at = source_updated_at or existing.source_published_at
            existing.expires_at = expires_at
            existing.source_confidence = src_conf
            existing.severity = sev or existing.severity
            existing.threat_category = category
            existing.threat_tags = clean_tags
            existing.source_reference = src_ref or existing.source_reference
            existing.raw_metadata = meta
            existing.status = status
            updated += 1
    db.flush()
    return accepted, rejected, updated


def _ingest_kev_records(
    db: Session,
    *,
    source_key: str,
    is_synthetic_fixture: bool,
    source_updated_at: datetime | None,
    raw_records: list[dict],
    now: datetime,
) -> tuple[int, int, int]:
    accepted = 0
    rejected = 0
    updated = 0

    for rec in raw_records:
        if not isinstance(rec, dict):
            rejected += 1
            continue
        raw_cve = rec.get("cveID") or rec.get("cve_id") or ""
        try:
            cve_id = normalize_cve_id(str(raw_cve))
        except IocValidationError:
            rejected += 1
            continue

        vendor = str(rec.get("vendorProject") or rec.get("vendor") or "").strip()[:128]
        product = str(rec.get("product") or "").strip()[:128]
        vname = str(rec.get("vulnerabilityName") or rec.get("vulnerability_name") or "").strip()[:255]
        short_desc = str(rec.get("shortDescription") or rec.get("short_description") or "").strip()[:1000]
        date_added = str(rec.get("dateAdded") or rec.get("date_added") or "").strip()[:32] or None
        due_date = str(rec.get("dueDate") or rec.get("due_date") or "").strip()[:32] or None
        ransom = str(rec.get("knownRansomwareCampaignUse") or rec.get("known_ransomware_use") or "Unknown").strip()[:32]
        req_act = str(rec.get("requiredAction") or rec.get("required_action") or "").strip()[:1000]

        existing = db.get(KevEntry, cve_id)
        if existing is None:
            db.add(
                KevEntry(
                    cve_id=cve_id,
                    vendor=vendor,
                    product=product,
                    vulnerability_name=vname,
                    short_description=short_desc,
                    date_added=date_added,
                    due_date=due_date,
                    known_ransomware_use=ransom,
                    required_action=req_act,
                    source_name=source_key,
                    is_synthetic_fixture=is_synthetic_fixture,
                    source_updated_at=source_updated_at,
                    ingested_at=now,
                )
            )
            accepted += 1
        else:
            existing.vendor = vendor or existing.vendor
            existing.product = product or existing.product
            existing.vulnerability_name = vname or existing.vulnerability_name
            existing.short_description = short_desc or existing.short_description
            existing.date_added = date_added or existing.date_added
            existing.due_date = due_date or existing.due_date
            existing.known_ransomware_use = ransom
            existing.required_action = req_act or existing.required_action
            existing.source_name = source_key
            existing.is_synthetic_fixture = is_synthetic_fixture
            existing.source_updated_at = source_updated_at or existing.source_updated_at
            existing.ingested_at = now
            updated += 1

        # Enrich matching CveRecord.kev flag safely if present in local CVE cache
        cve_row = db.get(CveRecord, cve_id)
        if cve_row is not None and not cve_row.kev:
            cve_row.kev = True

    db.flush()
    return accepted, rejected, updated


def sync_feed_source(
    db: Session,
    source_key: str,
    *,
    settings: Settings,
    trigger_mode: str = "manual",
    actor: str = "admin",
) -> dict:
    """Executes one threat feed adapter with strict error isolation, run logging, and audit provenance."""
    ensure_default_feed_sources(db, settings)
    key = source_key.strip().lower()
    src = db.query(ThreatFeedSource).filter_by(source_key=key).first()
    adapter = ADAPTER_REGISTRY.get(key)
    if src is None or adapter is None:
        raise HTTPException(status_code=404, detail=f"Unknown threat-intelligence feed source '{source_key}'.")

    now = datetime.now(timezone.utc)
    src.last_attempt_at = now
    run = ThreatFeedRun(
        source_id=src.id,
        source_key=src.source_key,
        trigger_mode=trigger_mode,
        actor=actor,
        status="running",
        started_at=now,
    )
    db.add(run)
    db.flush()

    try:
        fetch_res = adapter.fetch(settings)
        received = len(fetch_res.raw_records)
        if fetch_res.kind == "kev":
            accepted, rejected, updated = _ingest_kev_records(
                db,
                source_key=src.source_key,
                is_synthetic_fixture=fetch_res.is_synthetic_fixture,
                source_updated_at=fetch_res.source_updated_at,
                raw_records=fetch_res.raw_records,
                now=now,
            )
        else:
            accepted, rejected, updated = _ingest_ioc_records(
                db,
                source_key=src.source_key,
                is_synthetic_fixture=fetch_res.is_synthetic_fixture,
                source_updated_at=fetch_res.source_updated_at,
                raw_records=fetch_res.raw_records,
                now=now,
            )

        finished = datetime.now(timezone.utc)
        run.status = "partial" if (rejected > 0 and (accepted + updated) > 0) else "completed"
        run.finished_at = finished
        run.records_received = received
        run.records_accepted = accepted
        run.records_rejected = rejected
        run.records_updated = updated

        src.status = "degraded" if run.status == "partial" else "healthy"
        src.last_success_at = finished
        src.last_source_updated_at = fetch_res.source_updated_at or finished
        src.last_error = ""
        src.last_received_count = received
        src.last_accepted_count = accepted
        src.last_rejected_count = rejected
        src.last_updated_count = updated
        src.updated_at = finished

        append_audit_event(
            db,
            action="threat_feed_synced",
            target=src.source_key,
            technique="threat_intel_ingestion",
            allowed=True,
            reason=f"actor={actor}; mode={trigger_mode}; recv={received}; acc={accepted}; upd={updated}; rej={rejected}",
            commit=False,
        )
        db.commit()
        expire_stale_indicators(db, now=finished)
        db.refresh(src)
        db.refresh(run)
        return {"source": serialize_feed_source(src, stale_hours=settings.threat_intel_stale_hours), "run": serialize_feed_run(run)}
    except (FeedTransportError, ValueError, OSError) as exc:
        err_msg = f"{type(exc).__name__}: {str(exc)[:220]}"
        logger.warning("Threat feed '%s' sync failed: %s", src.source_key, err_msg)
        finished = datetime.now(timezone.utc)
        run.status = "failed"
        run.finished_at = finished
        run.error_summary = err_msg
        src.status = "error"
        src.last_error = err_msg
        src.updated_at = finished
        append_audit_event(
            db,
            action="threat_feed_sync_failed",
            target=src.source_key,
            technique="threat_intel_ingestion",
            allowed=False,
            reason=f"actor={actor}; mode={trigger_mode}; err={err_msg[:140]}",
            commit=False,
        )
        db.commit()
        db.refresh(src)
        db.refresh(run)
        return {"source": serialize_feed_source(src, stale_hours=settings.threat_intel_stale_hours), "run": serialize_feed_run(run)}


def sync_enabled_feeds(
    db: Session,
    *,
    settings: Settings,
    trigger_mode: str = "manual",
    actor: str = "admin",
) -> list[dict]:
    """Syncs every enabled feed independently — failure in one source never blocks other sources."""
    sources = ensure_default_feed_sources(db, settings)
    results: list[dict] = []
    for src in sources:
        if not src.enabled:
            continue
        results.append(
            sync_feed_source(db, src.source_key, settings=settings, trigger_mode=trigger_mode, actor=actor)
        )
    return results


def update_feed_source_config(
    db: Session,
    source_key: str,
    *,
    settings: Settings,
    enabled: bool | None = None,
    sync_interval_minutes: int | None = None,
    actor: str = "admin",
) -> dict:
    ensure_default_feed_sources(db, settings)
    src = db.query(ThreatFeedSource).filter_by(source_key=source_key.strip().lower()).first()
    if src is None:
        raise HTTPException(status_code=404, detail=f"Unknown threat-intelligence feed source '{source_key}'.")
    if enabled is not None:
        if enabled and not src.is_synthetic_fixture and not settings.threat_intel_live_enabled:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Cannot enable live feed '{src.source_key}' while DRISHTI_TI_LIVE_ENABLED is false. "
                    "Set DRISHTI_TI_LIVE_ENABLED=true explicitly to allow outbound public feed sync."
                ),
            )
        src.enabled = bool(enabled)
        if not src.enabled:
            src.status = "disabled"
        elif src.status == "disabled":
            src.status = "never_synced" if src.last_success_at is None else "healthy"
    if sync_interval_minutes is not None:
        src.sync_interval_minutes = max(15, min(10080, int(sync_interval_minutes)))
    src.updated_at = datetime.now(timezone.utc)
    append_audit_event(
        db,
        action="threat_feed_config_updated",
        target=src.source_key,
        technique="operator_control",
        allowed=True,
        reason=f"actor={actor}; enabled={src.enabled}; interval={src.sync_interval_minutes}m",
        commit=False,
    )
    db.commit()
    db.refresh(src)
    return serialize_feed_source(src, stale_hours=settings.threat_intel_stale_hours)
