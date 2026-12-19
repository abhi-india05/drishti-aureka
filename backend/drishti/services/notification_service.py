"""Alerting & notification foundation with deduplication, preferences & honest delivery boundaries (Work Package B).

Delivery honesty invariant:
* Only the local in-app inbox (`in_app`) is actively delivered (`recorded_local`).
* Future integration boundaries (`email_stub`, `webhook_stub`, `siem_stub`) are modelled via
  NotificationDeliveryAdapter and explicitly record `skipped` / `failed` with a clear
  unconfigured reason — never fabricating external delivery success.
* Notification payloads are sanitized and never include secrets, HMAC keys, or raw HTTP bodies.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.models import ChangeEvent, Notification, NotificationPreference

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
PRIORITY_BY_SEVERITY = {"Critical": "P1", "High": "P2", "Medium": "P3", "Low": "P4"}

DEFAULT_CHANNELS = (
    {
        "channel": "in_app",
        "enabled": True,
        "min_severity": "Medium",
        "include_entity_types": [],
        "target_summary": "Local SecOps alert inbox (active)",
    },
    {
        "channel": "email_stub",
        "enabled": False,
        "min_severity": "High",
        "include_entity_types": [],
        "target_summary": "Email integration boundary (not configured — no external delivery)",
    },
    {
        "channel": "webhook_stub",
        "enabled": False,
        "min_severity": "High",
        "include_entity_types": [],
        "target_summary": "Webhook integration boundary (not configured — no external delivery)",
    },
    {
        "channel": "siem_stub",
        "enabled": False,
        "min_severity": "Critical",
        "include_entity_types": [],
        "target_summary": "SIEM integration boundary (not configured — no external delivery)",
    },
)


@dataclass(frozen=True)
class DeliveryResult:
    status: str  # recorded_local | skipped | retrying | failed
    error: str = ""


class NotificationDeliveryAdapter:
    """Integration boundary for local and future external alert channels."""

    channel: str = "in_app"

    def deliver(self, notification: Notification, pref: NotificationPreference) -> DeliveryResult:
        raise NotImplementedError


class InAppDeliveryAdapter(NotificationDeliveryAdapter):
    channel = "in_app"

    def deliver(self, notification: Notification, pref: NotificationPreference) -> DeliveryResult:
        return DeliveryResult(status="recorded_local", error="")


class UnconfiguredExternalAdapter(NotificationDeliveryAdapter):
    """Explicit stub boundary for email/webhook/SIEM; never claims external delivery succeeded."""

    def __init__(self, channel: str):
        self.channel = channel

    def deliver(self, notification: Notification, pref: NotificationPreference) -> DeliveryResult:
        return DeliveryResult(
            status="failed",
            error=f"External channel '{self.channel}' adapter is not configured in this offline-first deployment.",
        )


ADAPTER_REGISTRY: dict[str, NotificationDeliveryAdapter] = {
    "in_app": InAppDeliveryAdapter(),
    "email_stub": UnconfiguredExternalAdapter("email_stub"),
    "webhook_stub": UnconfiguredExternalAdapter("webhook_stub"),
    "siem_stub": UnconfiguredExternalAdapter("siem_stub"),
}


def ensure_default_preferences(db: Session) -> list[NotificationPreference]:
    existing = {p.channel: p for p in db.query(NotificationPreference).all()}
    created = False
    for spec in DEFAULT_CHANNELS:
        if spec["channel"] not in existing:
            row = NotificationPreference(
                channel=spec["channel"],
                enabled=spec["enabled"],
                min_severity=spec["min_severity"],
                include_entity_types=list(spec["include_entity_types"]),
                target_summary=spec["target_summary"],
                updated_by="system",
            )
            db.add(row)
            created = True
    if created:
        db.commit()
    return db.query(NotificationPreference).order_by(NotificationPreference.id.asc()).all()


def serialize_preference(p: NotificationPreference) -> dict:
    return {
        "id": p.id,
        "channel": p.channel,
        "enabled": bool(p.enabled),
        "min_severity": p.min_severity,
        "include_entity_types": list(p.include_entity_types or []),
        "target_summary": p.target_summary,
        "external_delivery_implemented": p.channel == "in_app",
        "updated_by": p.updated_by,
        "updated_at": p.updated_at.isoformat() if p.updated_at else None,
    }


def serialize_notification(n: Notification) -> dict:
    return {
        "id": n.id,
        "dedup_key": n.dedup_key,
        "scan_id": n.scan_id,
        "change_event_id": n.change_event_id,
        "entity_type": n.entity_type,
        "entity_key": n.entity_key,
        "severity": n.severity,
        "priority": n.priority,
        "title": n.title,
        "summary": n.summary,
        "is_read": bool(n.is_read),
        "read_by": n.read_by,
        "read_at": n.read_at.isoformat() if n.read_at else None,
        "channel": n.channel,
        "delivery_status": n.delivery_status,
        "retry_count": n.retry_count,
        "max_retries": n.max_retries,
        "last_error": n.last_error or "",
        "created_at": n.created_at.isoformat() if n.created_at else None,
    }


def _normalize_severity(raw: str | None) -> str:
    s = str(raw or "Medium").strip().capitalize()
    return s if s in SEVERITY_RANK else "Medium"


def _sanitize_summary(text: str) -> str:
    cleaned = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    return cleaned[:400]


def create_notification_dedup(
    db: Session,
    *,
    dedup_key: str,
    entity_type: str,
    entity_key: str,
    severity: str,
    title: str,
    summary: str,
    scan_id: int | None = None,
    change_event_id: int | None = None,
    channel: str = "in_app",
    commit: bool = False,
) -> Notification | None:
    """Creates one deduplicated notification per (dedup_key, channel) if it meets channel preferences."""
    prefs = {p.channel: p for p in ensure_default_preferences(db)}
    pref = prefs.get(channel)
    sev = _normalize_severity(severity)
    if pref is None or not pref.enabled:
        return None
    if SEVERITY_RANK[sev] < SEVERITY_RANK.get(_normalize_severity(pref.min_severity), 2):
        return None
    allowed_types = {str(t).lower() for t in (pref.include_entity_types or [])}
    if allowed_types and entity_type.lower() not in allowed_types:
        return None

    existing = (
        db.query(Notification)
        .filter(Notification.dedup_key == dedup_key, Notification.channel == channel)
        .first()
    )
    if existing is not None:
        return None

    notif = Notification(
        dedup_key=dedup_key,
        scan_id=scan_id,
        change_event_id=change_event_id,
        entity_type=entity_type,
        entity_key=entity_key[:255],
        severity=sev,
        priority=PRIORITY_BY_SEVERITY[sev],
        title=_sanitize_summary(title)[:255],
        summary=_sanitize_summary(summary),
        is_read=False,
        channel=channel,
        delivery_status="pending",
        retry_count=0,
        max_retries=3,
        last_error="",
    )
    adapter = ADAPTER_REGISTRY.get(channel, UnconfiguredExternalAdapter(channel))
    res = adapter.deliver(notif, pref)
    notif.delivery_status = res.status
    notif.last_error = res.error
    try:
        with db.begin_nested():
            db.add(notif)
            db.flush()
    except IntegrityError:
        return None
    if commit:
        db.commit()
    return notif


def generate_notifications_for_scan(db: Session, scan_id: int) -> int:
    """Generates deduplicated alerts from a completed scan's ChangeEvents across enabled channels."""
    prefs = [p for p in ensure_default_preferences(db) if p.enabled]
    if not prefs:
        return 0
    changes = db.query(ChangeEvent).filter(ChangeEvent.scan_id == scan_id).order_by(ChangeEvent.id.asc()).all()
    created = 0
    for ch in changes:
        diff = ch.diff or {}
        if ch.entity_type == "technology" and ch.event_type == "CHANGED":
            summary = (
                f"Technology version {diff.get('direction', 'changed')}: "
                f"{diff.get('old_version')} -> {diff.get('new_version')} "
                f"(risk delta {ch.risk_delta:+.1f})."
            )
        elif ch.entity_type == "certificate":
            summary = f"TLS certificate change on {ch.entity_key}: {diff.get('reason', 'certificate attribute changed')}."
        elif ch.entity_type == "api":
            summary = f"API {ch.event_type.lower()} on {ch.entity_key} (risk delta {ch.risk_delta:+.1f})."
        elif ch.entity_type == "dependency":
            summary = f"Third-party dependency {ch.event_type.lower()}: {ch.entity_key}."
        else:
            summary = f"{ch.event_type} {ch.entity_type} detected: {ch.entity_key} (risk delta {ch.risk_delta:+.1f})."

        title = f"[{ch.significance}] {ch.event_type} {ch.entity_type}: {ch.entity_key}"
        dedup_key = f"scan:{scan_id}:{ch.entity_type}:{ch.entity_key}:{ch.event_type}"
        for pref in prefs:
            n = create_notification_dedup(
                db,
                dedup_key=dedup_key,
                entity_type=ch.entity_type,
                entity_key=ch.entity_key,
                severity=ch.significance,
                title=title,
                summary=summary,
                scan_id=scan_id,
                change_event_id=ch.id,
                channel=pref.channel,
                commit=False,
            )
            if n is not None:
                created += 1
    db.commit()
    return created


def list_notifications_payload(
    db: Session,
    *,
    is_read: bool | None = None,
    severity: str | None = None,
    delivery_status: str | None = None,
    entity_type: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    ensure_default_preferences(db)
    q = db.query(Notification)
    if is_read is not None:
        q = q.filter(Notification.is_read.is_(is_read))
    if severity:
        q = q.filter(Notification.severity == _normalize_severity(severity))
    if delivery_status:
        q = q.filter(Notification.delivery_status == delivery_status.strip().lower())
    if entity_type:
        q = q.filter(Notification.entity_type == entity_type.strip().lower())

    total = q.count()
    unread_count = db.query(Notification).filter(Notification.is_read.is_(False)).count()
    rows = q.order_by(Notification.id.desc()).offset(offset).limit(limit).all()
    return {
        "items": [serialize_notification(r) for r in rows],
        "total": total,
        "unread_count": unread_count,
        "limit": limit,
        "offset": offset,
    }


def mark_notification_read(db: Session, notification_id: int, *, is_read: bool, actor: str) -> dict:
    row = db.get(Notification, notification_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Notification #{notification_id} not found.")
    row.is_read = bool(is_read)
    row.read_by = actor if is_read else None
    row.read_at = datetime.now(timezone.utc) if is_read else None
    db.commit()
    db.refresh(row)
    return serialize_notification(row)


def mark_all_notifications_read(db: Session, *, actor: str) -> dict:
    now = datetime.now(timezone.utc)
    updated = (
        db.query(Notification)
        .filter(Notification.is_read.is_(False))
        .update({Notification.is_read: True, Notification.read_by: actor, Notification.read_at: now})
    )
    db.commit()
    return {"marked_read": int(updated)}


def retry_notification_delivery(db: Session, notification_id: int, *, actor: str) -> dict:
    row = db.get(Notification, notification_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Notification #{notification_id} not found.")
    if row.delivery_status == "recorded_local":
        raise HTTPException(status_code=409, detail="Notification is already delivered locally.")
    if row.retry_count >= row.max_retries:
        raise HTTPException(
            status_code=409,
            detail=f"Notification #{notification_id} reached max retries ({row.max_retries}).",
        )

    prefs = {p.channel: p for p in ensure_default_preferences(db)}
    pref = prefs.get(row.channel)
    adapter = ADAPTER_REGISTRY.get(row.channel, UnconfiguredExternalAdapter(row.channel))
    row.retry_count += 1
    res = adapter.deliver(row, pref) if pref else DeliveryResult("failed", "Channel preference missing.")
    row.delivery_status = "retrying" if (res.status == "failed" and row.retry_count < row.max_retries) else res.status
    row.last_error = res.error
    append_audit_event(
        db,
        action="notification_retry",
        target=f"notification:{row.id}",
        technique="alert_delivery",
        allowed=(res.status == "recorded_local"),
        reason=f"actor={actor}; channel={row.channel}; attempt={row.retry_count}/{row.max_retries}; status={row.delivery_status}",
        commit=False,
    )
    db.commit()
    db.refresh(row)
    return serialize_notification(row)


def update_notification_preference(
    db: Session,
    channel: str,
    *,
    enabled: bool,
    min_severity: str,
    include_entity_types: list[str],
    target_summary: str | None,
    actor: str,
) -> dict:
    prefs = {p.channel: p for p in ensure_default_preferences(db)}
    ch = channel.strip().lower()
    if ch not in prefs:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown notification channel '{channel}'. Supported: {', '.join(sorted(prefs.keys()))}",
        )
    pref = prefs[ch]
    pref.enabled = bool(enabled)
    pref.min_severity = _normalize_severity(min_severity)
    pref.include_entity_types = [str(t).strip().lower() for t in include_entity_types if str(t).strip()]
    if target_summary is not None and target_summary.strip():
        pref.target_summary = target_summary.strip()[:255]
    pref.updated_by = actor
    pref.updated_at = datetime.now(timezone.utc)
    append_audit_event(
        db,
        action="notification_preference_updated",
        target=ch,
        technique="operator_control",
        allowed=True,
        reason=f"actor={actor}; enabled={pref.enabled}; min_severity={pref.min_severity}",
        commit=False,
    )
    db.commit()
    db.refresh(pref)
    return serialize_preference(pref)
