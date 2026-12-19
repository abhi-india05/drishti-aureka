"""SIEM, SOAR & ITSM Integration Readiness & Local Test Receiver Service (Phase 6)."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.config import Settings
from drishti.core.models import IntegrationConnector, IntegrationDeliveryLog

DEFAULT_CONNECTORS = (
    {
        "connector_key": "siem_local_test", "name": "SIEM Event Stream (Local Test Receiver)",
        "connector_type": "siem", "enabled": True, "test_mode": True,
        "target_url": "local://drishti/integrations/test-receiver", "auth_scheme": "hmac_sha256",
        "event_schema_version": "1.0", "event_types": ["threat_match.created", "finding.critical", "remediation.reopened"],
        "status": "test_receiver_active",
    },
    {
        "connector_key": "itsm_jira_stub", "name": "ITSM Ticketing Connector (External — Unconfigured)",
        "connector_type": "itsm", "enabled": False, "test_mode": False,
        "target_url": "", "auth_scheme": "bearer", "event_schema_version": "1.0",
        "event_types": ["remediation.assigned", "remediation.verified_fixed"], "status": "unconfigured_external",
    },
    {
        "connector_key": "soar_webhook_stub", "name": "SOAR Playbook Webhook (External — Unconfigured)",
        "connector_type": "soar", "enabled": False, "test_mode": False,
        "target_url": "", "auth_scheme": "hmac_sha256", "event_schema_version": "1.0",
        "event_types": ["threat_match.confirmed", "scan.high_risk_delta"], "status": "unconfigured_external",
    },
)


def ensure_default_connectors(db: Session) -> list[IntegrationConnector]:
    existing = {c.connector_key: c for c in db.query(IntegrationConnector).all()}
    created = False
    for spec in DEFAULT_CONNECTORS:
        if spec["connector_key"] not in existing:
            db.add(IntegrationConnector(**spec, updated_by="system"))
            created = True
    if created:
        db.commit()
    return db.query(IntegrationConnector).order_by(IntegrationConnector.id.asc()).all()


def serialize_connector(c: IntegrationConnector) -> dict:
    return {
        "id": c.id, "connector_key": c.connector_key, "name": c.name, "connector_type": c.connector_type,
        "enabled": bool(c.enabled), "test_mode": bool(c.test_mode), "target_url": c.target_url,
        "auth_scheme": c.auth_scheme, "event_schema_version": c.event_schema_version,
        "event_types": list(c.event_types or []), "status": c.status,
        "external_configured": bool(not c.test_mode and c.target_url.startswith("https://")),
        "last_delivery_at": c.last_delivery_at.isoformat() if c.last_delivery_at else None,
        "last_error": c.last_error or "", "updated_by": c.updated_by,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
    }


def serialize_delivery_log(d: IntegrationDeliveryLog) -> dict:
    return {
        "id": d.id, "connector_key": d.connector_key, "dedup_key": d.dedup_key, "event_type": d.event_type,
        "event_schema_version": d.event_schema_version, "payload": d.payload or {},
        "signature_preview": d.signature_preview, "delivery_mode": d.delivery_mode,
        "delivery_status": d.delivery_status, "retry_count": d.retry_count, "max_retries": d.max_retries,
        "last_error": d.last_error or "", "created_at": d.created_at.isoformat() if d.created_at else None,
    }


def build_normalized_event_envelope(*, event_type: str, entity_type: str, entity_key: str, severity: str, summary: str, details: dict | None = None, schema_version: str = "1.0") -> dict:
    return {
        "event_schema_version": schema_version, "producer": "drishti-easm",
        "emitted_at": datetime.now(timezone.utc).isoformat(), "event_type": event_type,
        "severity": severity, "entity": {"type": entity_type, "key": entity_key},
        "summary": str(summary)[:320], "details": details or {},
    }


def _sign_envelope(envelope: dict, secret: str) -> str:
    raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new((secret or "drishti-local-test-signing-key").encode("utf-8"), raw, hashlib.sha256).hexdigest()


def dispatch_integration_event(db: Session, *, connector_key: str, dedup_key: str, event_type: str, entity_type: str, entity_key: str, severity: str, summary: str, details: dict | None = None, settings: Settings | None = None, actor: str = "admin") -> dict:
    ensure_default_connectors(db)
    conn = db.query(IntegrationConnector).filter_by(connector_key=connector_key.strip().lower()).first()
    if conn is None:
        raise HTTPException(status_code=404, detail=f"Unknown integration connector '{connector_key}'.")

    existing = db.query(IntegrationDeliveryLog).filter_by(connector_key=conn.connector_key, dedup_key=dedup_key).first()
    if existing is not None:
        return {"deduplicated": True, "delivery": serialize_delivery_log(existing)}

    envelope = build_normalized_event_envelope(event_type=event_type, entity_type=entity_type, entity_key=entity_key, severity=severity, summary=summary, details=details, schema_version=conn.event_schema_version or "1.0")
    sig = _sign_envelope(envelope, settings.scope_secret if settings else "")
    now = datetime.now(timezone.utc)

    if conn.test_mode:
        delivery_mode, delivery_status, last_err = "local_test_receiver", "delivered_test_receiver", ""
        conn.last_delivery_at, conn.last_error, conn.status = now, "", "test_receiver_active"
    else:
        delivery_mode, delivery_status = "external_unconfigured", "failed_unconfigured"
        last_err = f"External connector '{conn.connector_key}' has no live outbound dispatch enabled in this offline-first deployment; enable test_mode for local receiver verification."
        conn.last_error, conn.status = last_err, "unconfigured_external"

    log = IntegrationDeliveryLog(
        connector_key=conn.connector_key, dedup_key=dedup_key[:255], event_type=event_type[:64],
        event_schema_version=conn.event_schema_version or "1.0", payload=envelope,
        signature_preview=f"sha256:{sig[:16]}...", delivery_mode=delivery_mode,
        delivery_status=delivery_status, retry_count=0, max_retries=3, last_error=last_err, created_at=now,
    )
    try:
        with db.begin_nested():
            db.add(log)
            db.flush()
    except IntegrityError:
        dup = db.query(IntegrationDeliveryLog).filter_by(connector_key=conn.connector_key, dedup_key=dedup_key).first()
        return {"deduplicated": True, "delivery": serialize_delivery_log(dup)}

    append_audit_event(
        db, action="integration_event_dispatched", target=conn.connector_key, technique="integration_delivery",
        allowed=(delivery_status == "delivered_test_receiver"),
        reason=f"actor={actor}; event={event_type}; mode={delivery_mode}; status={delivery_status}", commit=False,
    )
    db.commit()
    db.refresh(log)
    return {"deduplicated": False, "delivery": serialize_delivery_log(log)}


def update_connector_config(db: Session, connector_key: str, *, enabled: bool | None = None, test_mode: bool | None = None, target_url: str | None = None, event_types: list[str] | None = None, actor: str = "admin") -> dict:
    ensure_default_connectors(db)
    conn = db.query(IntegrationConnector).filter_by(connector_key=connector_key.strip().lower()).first()
    if conn is None:
        raise HTTPException(status_code=404, detail=f"Unknown integration connector '{connector_key}'.")
    if enabled is not None: conn.enabled = bool(enabled)
    if test_mode is not None: conn.test_mode = bool(test_mode)
    if target_url is not None:
        clean_url = target_url.strip()
        if clean_url and not (clean_url.startswith("https://") or clean_url.startswith("local://")):
            raise HTTPException(status_code=422, detail="Integration target_url must use https:// or local://.")
        conn.target_url = clean_url[:512]
    if event_types is not None:
        conn.event_types = [str(e).strip()[:64] for e in event_types[:20] if str(e).strip()]
    conn.status = "disabled" if not conn.enabled else ("test_receiver_active" if conn.test_mode else "unconfigured_external")
    conn.updated_by, conn.updated_at = actor, datetime.now(timezone.utc)
    append_audit_event(db, action="integration_connector_updated", target=conn.connector_key, technique="operator_control", allowed=True, reason=f"actor={actor}; enabled={conn.enabled}; test_mode={conn.test_mode}; status={conn.status}", commit=False)
    db.commit()
    db.refresh(conn)
    return serialize_connector(conn)


def retry_delivery_log(db: Session, log_id: int, *, actor: str = "admin") -> dict:
    log = db.get(IntegrationDeliveryLog, log_id)
    if log is None: raise HTTPException(status_code=404, detail=f"Delivery log #{log_id} not found.")
    if log.delivery_status == "delivered_test_receiver": raise HTTPException(status_code=409, detail="Delivery already completed in local test receiver.")
    if log.retry_count >= log.max_retries: raise HTTPException(status_code=409, detail=f"Delivery #{log_id} reached max retries ({log.max_retries}).")
    conn = db.query(IntegrationConnector).filter_by(connector_key=log.connector_key).first()
    log.retry_count += 1
    if conn and conn.test_mode:
        log.delivery_mode, log.delivery_status, log.last_error = "local_test_receiver", "delivered_test_receiver", ""
    else:
        log.delivery_status = "retrying" if log.retry_count < log.max_retries else "failed_unconfigured"
    append_audit_event(db, action="integration_delivery_retried", target=f"delivery:{log.id}", technique="integration_delivery", allowed=(log.delivery_status == "delivered_test_receiver"), reason=f"actor={actor}; attempt={log.retry_count}/{log.max_retries}; status={log.delivery_status}", commit=False)
    db.commit()
    db.refresh(log)
    return serialize_delivery_log(log)
