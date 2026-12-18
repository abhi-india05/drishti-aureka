"""Remediation ownership, analyst-claimed fix vs system-verified fix & reopening service (Work Package C).

Core Integrity Invariant:
* Analysts may set status to: open | in_progress | analyst_marked_fixed | accepted_risk.
* Analysts CANNOT set status to 'verified_fixed' directly (HTTP 422).
* Only reconcile_remediations_after_scan() promotes analyst_marked_fixed -> verified_fixed
  when a subsequent completed scan confirms the finding is gone/suppressed, or transitions
  verified_fixed / analyst_marked_fixed -> reopened if the issue returns.
"""

from __future__ import annotations

from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.models import Asset, EntityObservation, Finding, FindingRemediation, RemediationHistory
from drishti.services.notification_service import create_notification_dedup

ANALYST_ALLOWED_STATUSES = {"open", "in_progress", "analyst_marked_fixed", "accepted_risk"}


def _parse_due_date(raw: str | None) -> datetime | None:
    if raw is None or not str(raw).strip():
        return None
    try:
        dt = datetime.fromisoformat(str(raw).strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid ISO date/timestamp for 'due_date'.")


def serialize_remediation(rem: FindingRemediation, finding: Finding | None = None, asset_fqdn: str = "") -> dict:
    now = datetime.now(timezone.utc)
    due_dt = rem.due_date
    if due_dt is not None and due_dt.tzinfo is None:
        due_dt = due_dt.replace(tzinfo=timezone.utc)
    is_overdue = bool(
        due_dt is not None
        and due_dt < now
        and rem.status not in ("verified_fixed", "accepted_risk")
    )
    return {
        "id": rem.id,
        "finding_id": rem.finding_id,
        "finding_title": finding.title if finding else "",
        "finding_kind": finding.kind if finding else "",
        "finding_severity": finding.severity if finding else "",
        "finding_risk_score": float(finding.risk_score or 0.0) if finding else 0.0,
        "finding_verdict": finding.verdict if finding else "",
        "finding_active": bool(finding and finding.status == "active" and finding.verdict in ("Applicable", "Likely")),
        "asset": asset_fqdn,
        "remediation_action": finding.remediation_action if finding else "",
        "assignee": rem.assignee or "",
        "owner_team": rem.owner_team or "",
        "status": rem.status,
        "priority": rem.priority,
        "due_date": rem.due_date.isoformat() if rem.due_date else None,
        "is_overdue": is_overdue,
        "notes": rem.notes or "",
        "evidence_note": rem.evidence_note or "",
        "analyst_marked_fixed_at": rem.analyst_marked_fixed_at.isoformat() if rem.analyst_marked_fixed_at else None,
        "analyst_marked_fixed_by": rem.analyst_marked_fixed_by,
        "system_verified_at": rem.system_verified_at.isoformat() if rem.system_verified_at else None,
        "system_verified_scan_id": rem.system_verified_scan_id,
        "reopened_count": int(rem.reopened_count or 0),
        "last_reopened_at": rem.last_reopened_at.isoformat() if rem.last_reopened_at else None,
        "last_reopened_scan_id": rem.last_reopened_scan_id,
        "updated_by": rem.updated_by,
        "updated_at": rem.updated_at.isoformat() if rem.updated_at else None,
    }


def serialize_history(h: RemediationHistory) -> dict:
    return {
        "id": h.id,
        "remediation_id": h.remediation_id,
        "finding_id": h.finding_id,
        "from_status": h.from_status,
        "to_status": h.to_status,
        "actor": h.actor,
        "actor_type": h.actor_type,
        "note": h.note or "",
        "evidence_note": h.evidence_note or "",
        "scan_id": h.scan_id,
        "audit_log_id": h.audit_log_id,
        "created_at": h.created_at.isoformat() if h.created_at else None,
    }


def upsert_finding_remediation(
    db: Session,
    finding_id: int,
    *,
    assignee: str | None = None,
    owner_team: str | None = None,
    status: str | None = None,
    priority: str | None = None,
    due_date: str | None = None,
    notes: str | None = None,
    evidence_note: str | None = None,
    actor: str = "analyst",
) -> dict:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding #{finding_id} not found.")

    if status is not None:
        st_norm = status.strip().lower()
        if st_norm == "verified_fixed":
            raise HTTPException(
                status_code=422,
                detail=(
                    "Analysts cannot directly mark a finding 'verified_fixed'. "
                    "Use 'analyst_marked_fixed'; Drishti will promote to 'verified_fixed' "
                    "automatically after a subsequent scan confirms remediation."
                ),
            )
        if st_norm not in ANALYST_ALLOWED_STATUSES:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid remediation status '{status}'. Allowed: {', '.join(sorted(ANALYST_ALLOWED_STATUSES))}.",
            )
    else:
        st_norm = None

    now = datetime.now(timezone.utc)
    rem = db.query(FindingRemediation).filter_by(finding_id=finding.id).first()
    if rem is None:
        prev_status = "open"
        rem = FindingRemediation(
            finding_id=finding.id,
            status=st_norm or "open",
            priority=priority or (finding.severity if finding.severity in ("Critical", "High", "Medium", "Low") else "Medium"),
            updated_by=actor,
            updated_at=now,
            created_at=now,
        )
        db.add(rem)
        db.flush()
    else:
        prev_status = rem.status

    if assignee is not None:
        rem.assignee = assignee.strip()[:128]
    if owner_team is not None:
        rem.owner_team = owner_team.strip()[:128]
    if priority is not None:
        rem.priority = priority.strip().capitalize()
    if due_date is not None:
        rem.due_date = _parse_due_date(due_date)
    if notes is not None:
        rem.notes = notes.strip()[:2000]
    if evidence_note is not None:
        rem.evidence_note = evidence_note.strip()[:2000]

    new_status = st_norm or rem.status
    rem.status = new_status
    if new_status == "analyst_marked_fixed":
        rem.analyst_marked_fixed_at = now
        rem.analyst_marked_fixed_by = actor
    rem.updated_by = actor
    rem.updated_at = now

    audit_entry = append_audit_event(
        db,
        action="remediation_updated",
        target=f"finding:{finding.id}",
        technique="remediation_workflow",
        allowed=True,
        reason=f"actor={actor}; {prev_status}->{new_status}; assignee={rem.assignee or '-'}; team={rem.owner_team or '-'}",
        commit=False,
    )
    db.add(
        RemediationHistory(
            remediation_id=rem.id,
            finding_id=finding.id,
            from_status=prev_status,
            to_status=new_status,
            actor=actor,
            actor_type="analyst",
            note=(notes or "").strip()[:500],
            evidence_note=(evidence_note or "").strip()[:500],
            scan_id=None,
            audit_log_id=audit_entry.id,
        )
    )
    db.commit()
    db.refresh(rem)
    asset = db.get(Asset, finding.asset_id)
    return serialize_remediation(rem, finding, asset.fqdn if asset else "")


def reconcile_remediations_after_scan(db: Session, scan_id: int) -> dict:
    """System-driven post-scan remediation verification & regression reopening.

    Compares tracked FindingRemediation rows against the newly completed scan's immutable
    Finding observations:
    * analyst_marked_fixed + finding absent/suppressed in scan -> promoted to verified_fixed.
    * verified_fixed or analyst_marked_fixed + finding active/actionable in scan -> reopened!
    """
    remediations = db.query(FindingRemediation).all()
    if not remediations:
        return {"verified": 0, "reopened": 0}

    obs_rows = (
        db.query(EntityObservation)
        .filter_by(scan_id=scan_id, entity_type="finding")
        .all()
    )
    actionable_ids = {
        r.entity_id
        for r in obs_rows
        if (r.snapshot or {}).get("verdict") in ("Applicable", "Likely")
    }

    now = datetime.now(timezone.utc)
    verified = 0
    reopened = 0

    for rem in remediations:
        is_still_present = rem.finding_id in actionable_ids
        finding = db.get(Finding, rem.finding_id)
        target_label = finding.title if finding else f"finding:{rem.finding_id}"

        if rem.status == "analyst_marked_fixed" and not is_still_present:
            prev = rem.status
            rem.status = "verified_fixed"
            rem.system_verified_at = now
            rem.system_verified_scan_id = scan_id
            rem.updated_by = "system:scan_verifier"
            rem.updated_at = now
            audit_entry = append_audit_event(
                db,
                action="remediation_verified_fixed",
                target=f"finding:{rem.finding_id}",
                technique="scan_verification",
                allowed=True,
                reason=f"scan_id={scan_id}; {prev}->verified_fixed; finding absent/suppressed",
                commit=False,
            )
            db.add(
                RemediationHistory(
                    remediation_id=rem.id,
                    finding_id=rem.finding_id,
                    from_status=prev,
                    to_status="verified_fixed",
                    actor="system:scan_verifier",
                    actor_type="system",
                    note=f"Independently verified remediated by Scan #{scan_id}.",
                    evidence_note=f"Finding absent from actionable observations in Scan #{scan_id}.",
                    scan_id=scan_id,
                    audit_log_id=audit_entry.id,
                )
            )
            verified += 1

        elif rem.status in ("verified_fixed", "analyst_marked_fixed") and is_still_present:
            prev = rem.status
            rem.status = "reopened"
            rem.reopened_count = int(rem.reopened_count or 0) + 1
            rem.last_reopened_at = now
            rem.last_reopened_scan_id = scan_id
            rem.updated_by = "system:scan_verifier"
            rem.updated_at = now
            audit_entry = append_audit_event(
                db,
                action="remediation_reopened",
                target=f"finding:{rem.finding_id}",
                technique="scan_verification",
                allowed=True,
                reason=f"scan_id={scan_id}; {prev}->reopened; finding still present (count={rem.reopened_count})",
                commit=False,
            )
            db.add(
                RemediationHistory(
                    remediation_id=rem.id,
                    finding_id=rem.finding_id,
                    from_status=prev,
                    to_status="reopened",
                    actor="system:scan_verifier",
                    actor_type="system",
                    note=f"Reopened automatically: issue still observed in Scan #{scan_id}.",
                    evidence_note=f"Finding #{rem.finding_id} remained actionable in Scan #{scan_id}.",
                    scan_id=scan_id,
                    audit_log_id=audit_entry.id,
                )
            )
            create_notification_dedup(
                db,
                dedup_key=f"scan:{scan_id}:remediation:finding:{rem.finding_id}:REOPENED",
                entity_type="remediation",
                entity_key=target_label,
                severity=finding.severity if finding else "High",
                title=f"[REOPENED] Remediation failed verification: {target_label}",
                summary=f"Finding #{rem.finding_id} was marked '{prev}' but remained active in Scan #{scan_id}. Reopened count: {rem.reopened_count}.",
                scan_id=scan_id,
                channel="in_app",
                commit=False,
            )
            reopened += 1

    if verified or reopened:
        db.commit()
    return {"verified": verified, "reopened": reopened}


def list_remediations_payload(
    db: Session,
    *,
    status: str | None = None,
    assignee: str | None = None,
    priority: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    # Include all active actionable findings (auto-materialized as virtual 'open' view if not yet assigned)
    rem_by_fid = {r.finding_id: r for r in db.query(FindingRemediation).all()}
    findings = db.query(Finding).order_by(Finding.risk_score.desc(), Finding.id.asc()).all()
    asset_map = {a.id: a.fqdn for a in db.query(Asset).all()}

    items: list[dict] = []
    for f in findings:
        rem = rem_by_fid.get(f.id)
        if rem is None:
            if f.status != "active" or f.verdict not in ("Applicable", "Likely"):
                continue
            item = {
                "id": None,
                "finding_id": f.id,
                "finding_title": f.title,
                "finding_kind": f.kind,
                "finding_severity": f.severity,
                "finding_risk_score": float(f.risk_score or 0.0),
                "finding_verdict": f.verdict,
                "finding_active": True,
                "asset": asset_map.get(f.asset_id, ""),
                "remediation_action": f.remediation_action or f.title,
                "assignee": "",
                "owner_team": "",
                "status": "open",
                "priority": f.severity if f.severity in ("Critical", "High", "Medium", "Low") else "Medium",
                "due_date": None,
                "is_overdue": False,
                "notes": "",
                "evidence_note": "",
                "analyst_marked_fixed_at": None,
                "analyst_marked_fixed_by": None,
                "system_verified_at": None,
                "system_verified_scan_id": None,
                "reopened_count": 0,
                "last_reopened_at": None,
                "last_reopened_scan_id": None,
                "updated_by": None,
                "updated_at": None,
            }
        else:
            item = serialize_remediation(rem, f, asset_map.get(f.asset_id, ""))

        if status and item["status"].lower() != status.strip().lower():
            continue
        if assignee and assignee.strip().lower() not in item["assignee"].lower():
            continue
        if priority and item["priority"].lower() != priority.strip().lower():
            continue
        items.append(item)

    total = len(items)
    return {
        "items": items[offset : offset + limit],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def get_remediation_summary(db: Session) -> dict:
    payload = list_remediations_payload(db, limit=1000, offset=0)
    items = payload["items"]
    counts = {
        "open": 0,
        "in_progress": 0,
        "analyst_marked_fixed": 0,
        "verified_fixed": 0,
        "reopened": 0,
        "accepted_risk": 0,
    }
    open_risk = 0.0
    analyst_claimed_risk = 0.0
    verified_removed_risk = 0.0
    overdue = 0

    for it in items:
        st = it["status"]
        if st in counts:
            counts[st] += 1
        r = float(it["finding_risk_score"] or 0.0)
        if st in ("open", "in_progress", "reopened"):
            open_risk += r
        elif st == "analyst_marked_fixed":
            analyst_claimed_risk += r
        elif st == "verified_fixed":
            verified_removed_risk += r
        if it["is_overdue"]:
            overdue += 1

    return {
        "counts_by_status": counts,
        "overdue_count": overdue,
        "open_risk_score": round(open_risk, 1),
        "analyst_claimed_fixed_risk": round(analyst_claimed_risk, 1),
        "system_verified_risk_removed": round(verified_removed_risk, 1),
        "verification_note": (
            "Analyst-claimed fixes ('analyst_marked_fixed') are tracked separately from "
            "system-verified risk reduction ('verified_fixed'), which requires confirmation by a subsequent scan."
        ),
    }


def get_remediation_history_payload(db: Session, finding_id: int) -> list[dict]:
    if db.get(Finding, finding_id) is None:
        raise HTTPException(status_code=404, detail=f"Finding #{finding_id} not found.")
    rows = (
        db.query(RemediationHistory)
        .filter_by(finding_id=finding_id)
        .order_by(RemediationHistory.id.desc())
        .all()
    )
    return [serialize_history(r) for r in rows]
