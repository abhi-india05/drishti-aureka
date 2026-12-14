"""Analyst feedback persistence, review lifecycle, and audit orchestration service (Phase C)."""

from __future__ import annotations

from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy.orm import Session

from drishti.api.schemas import FeedbackRequest, FeedbackReviewRequest
from drishti.core.audit_helper import append_audit_event
from drishti.core.models import AnalystFeedback, Asset, EntityObservation, Finding, Scan
from drishti.engines.model_registry import compute_asset_feature_vectors


def serialize_feedback(r: AnalystFeedback) -> dict:
    return {
        "id": r.id,
        "feedback_id": r.id,
        "subject_type": r.subject_type,
        "subject_id": r.subject_id,
        "asset_id": r.subject_id,
        "entity_key": r.entity_key,
        "fqdn": r.entity_key,
        "original_prediction": r.original_prediction or "",
        "original_confidence": round(float(r.original_confidence or 0.0), 4),
        "model_version_at_prediction": r.model_version_at_prediction or "",
        "label": r.label,
        "analyst_label": r.label,
        "corrected_label": r.corrected_label or "",
        "reason": r.reason or "",
        "note": r.note or "",
        "reviewer": r.reviewer,
        "status": r.status,
        "scan_id": r.scan_id,
        "finding_id": r.finding_id,
        "observation_id": r.observation_id,
        "audit_log_id": r.audit_log_id,
        "reviewed_by": r.reviewed_by,
        "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


def apply_approved_feedback_to_asset(db: Session, asset: Asset, label: str) -> None:
    asset.analyst_label = label
    if label in ("confirmed", "rejected"):
        if label == "confirmed":
            asset.in_inventory = True
        asset.is_shadow = False
        db.query(Finding).filter(
            Finding.asset_id == asset.id,
            Finding.kind == "shadow_asset",
            Finding.status == "active",
        ).update({Finding.status: "gone"})


def submit_asset_feedback(
    db: Session,
    req: FeedbackRequest,
    *,
    org_name: str,
    domains: list[str],
    actor_override: str | None = None,
) -> dict:
    asset = db.get(Asset, req.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    reviewer = actor_override if actor_override else (req.reviewer.strip() or "analyst")
    note = req.note.strip()
    reason = req.reason.strip()
    corrected_label = req.corrected_label.strip()

    resolved_scan_id = req.scan_id
    if resolved_scan_id is not None:
        if db.get(Scan, resolved_scan_id) is None:
            raise HTTPException(status_code=422, detail=f"Referenced scan_id={resolved_scan_id} does not exist.")
    else:
        latest_scan = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).first()
        resolved_scan_id = latest_scan.id if latest_scan else None

    if req.finding_id is not None:
        finding = db.get(Finding, req.finding_id)
        if finding is None or finding.asset_id != asset.id:
            raise HTTPException(
                status_code=422,
                detail="Cross-entity reference rejected: finding_id does not belong to the specified asset.",
            )

    if req.observation_id is not None:
        obs = db.get(EntityObservation, req.observation_id)
        if obs is None or obs.entity_type != "asset" or obs.entity_id != asset.id:
            raise HTTPException(
                status_code=422,
                detail="Cross-entity reference rejected: observation_id does not belong to the specified asset.",
            )

    duplicate = (
        db.query(AnalystFeedback)
        .filter(
            AnalystFeedback.subject_type == "asset",
            AnalystFeedback.subject_id == asset.id,
            AnalystFeedback.label == req.label,
            AnalystFeedback.corrected_label == corrected_label,
            AnalystFeedback.note == note,
            AnalystFeedback.status.in_(["pending_review", "approved"]),
        )
        .first()
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=409,
            detail=f"Duplicate feedback already exists (feedback_id={duplicate.id}, status={duplicate.status}).",
        )

    original_prediction = (
        "owned_shadow" if asset.is_shadow else ("owned_inventory" if asset.in_inventory else "unattributed")
    )
    original_confidence = float(asset.attribution_score or 0.0)
    model_version = asset.attribution_model_version or "synthetic-baseline"

    active_assets = db.query(Asset).filter(Asset.status == "active").all()
    if all(a.id != asset.id for a in active_assets):
        active_assets.append(asset)
    feats_by_id, _, _ = compute_asset_feature_vectors(active_assets, org_name, domains)
    feature_snapshot = feats_by_id.get(asset.id, [0.0] * 8)

    if req.status == "approved":
        db.query(AnalystFeedback).filter(
            AnalystFeedback.subject_type == "asset",
            AnalystFeedback.subject_id == asset.id,
            AnalystFeedback.status == "approved",
        ).update({AnalystFeedback.status: "superseded"})

    action_name = f"analyst_feedback_{req.label}"
    audit_parts = [f"status={req.status}", f"reviewer={reviewer}", f"orig={original_prediction}({original_confidence:.2f})"]
    if corrected_label:
        audit_parts.append(f"corrected={corrected_label}")
    if reason:
        audit_parts.append(f"reason={reason[:60]}")
    if note:
        audit_parts.append(f"note={note[:60]}")

    audit_entry = append_audit_event(
        db,
        action=action_name,
        target=asset.fqdn,
        technique="analyst_decision",
        allowed=True,
        reason="; ".join(audit_parts),
        commit=False,
    )

    fb_row = AnalystFeedback(
        subject_type="asset",
        subject_id=asset.id,
        entity_key=asset.fqdn,
        original_prediction=original_prediction,
        original_confidence=original_confidence,
        model_version_at_prediction=model_version,
        label=req.label,
        corrected_label=corrected_label,
        reason=reason,
        note=note,
        reviewer=reviewer,
        status=req.status,
        scan_id=resolved_scan_id,
        finding_id=req.finding_id,
        observation_id=req.observation_id,
        feature_snapshot=feature_snapshot,
        audit_log_id=audit_entry.id,
        reviewed_by=reviewer if req.status == "approved" else None,
        reviewed_at=datetime.now(timezone.utc) if req.status == "approved" else None,
    )
    db.add(fb_row)

    if req.status == "approved":
        apply_approved_feedback_to_asset(db, asset, req.label)

    db.commit()
    db.refresh(fb_row)
    return serialize_feedback(fb_row)


def review_asset_feedback(
    db: Session,
    feedback_id: int,
    req: FeedbackReviewRequest,
    *,
    actor_override: str | None = None,
) -> dict:
    fb_row = db.get(AnalystFeedback, feedback_id)
    if not fb_row:
        raise HTTPException(status_code=404, detail="Feedback record not found")
    if fb_row.status == "superseded":
        raise HTTPException(status_code=409, detail="Superseded feedback cannot be re-reviewed.")
    if fb_row.status == req.status:
        raise HTTPException(status_code=409, detail=f"Feedback #{feedback_id} is already '{req.status}'.")

    reviewer = actor_override if actor_override else (req.reviewer.strip() or "lead-analyst")
    note_suffix = f"; note={req.note.strip()[:80]}" if req.note.strip() else ""

    if req.status == "approved":
        db.query(AnalystFeedback).filter(
            AnalystFeedback.subject_type == fb_row.subject_type,
            AnalystFeedback.subject_id == fb_row.subject_id,
            AnalystFeedback.id != fb_row.id,
            AnalystFeedback.status == "approved",
        ).update({AnalystFeedback.status: "superseded"})
        asset = db.get(Asset, fb_row.subject_id)
        if asset is not None:
            apply_approved_feedback_to_asset(db, asset, fb_row.label)

    audit_entry = append_audit_event(
        db,
        action="analyst_feedback_review",
        target=fb_row.entity_key,
        technique="analyst_decision",
        allowed=(req.status == "approved"),
        reason=f"feedback_id={fb_row.id}; {fb_row.status}->{req.status}; reviewer={reviewer}{note_suffix}",
        commit=False,
    )
    fb_row.status = req.status
    fb_row.reviewed_by = reviewer
    fb_row.reviewed_at = datetime.now(timezone.utc)
    fb_row.audit_log_id = audit_entry.id
    db.commit()
    db.refresh(fb_row)
    return serialize_feedback(fb_row)


def list_feedback_records(
    db: Session,
    *,
    asset_id: int | None = None,
    decision: str | None = None,
    status: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    q = db.query(AnalystFeedback)
    if asset_id is not None:
        q = q.filter(AnalystFeedback.subject_id == asset_id)
    if decision:
        q = q.filter(AnalystFeedback.label == decision.strip().lower())
    if status:
        q = q.filter(AnalystFeedback.status == status.strip().lower())
    if since:
        try:
            q = q.filter(AnalystFeedback.created_at >= datetime.fromisoformat(since.replace("Z", "+00:00")))
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid ISO timestamp for 'since'.")
    if until:
        try:
            q = q.filter(AnalystFeedback.created_at <= datetime.fromisoformat(until.replace("Z", "+00:00")))
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid ISO timestamp for 'until'.")

    total = q.count()
    rows = q.order_by(AnalystFeedback.id.desc()).offset(offset).limit(limit).all()
    return {
        "items": [serialize_feedback(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def get_asset_feedback_summary(db: Session, asset_id: int) -> dict:
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    rows = (
        db.query(AnalystFeedback)
        .filter(AnalystFeedback.subject_type == "asset", AnalystFeedback.subject_id == asset.id)
        .order_by(AnalystFeedback.id.desc())
        .all()
    )
    return {
        "asset": {
            "id": asset.id,
            "fqdn": asset.fqdn,
            "attribution_score": asset.attribution_score,
            "attribution_model_version": asset.attribution_model_version or "synthetic-baseline",
            "is_shadow": asset.is_shadow,
            "in_inventory": asset.in_inventory,
            "analyst_label": asset.analyst_label,
        },
        "items": [serialize_feedback(r) for r in rows],
        "total": len(rows),
    }
