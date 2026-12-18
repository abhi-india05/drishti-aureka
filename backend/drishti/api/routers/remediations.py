from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.api.schemas import RemediationUpsertRequest
from drishti.core.models import Asset, Finding, FindingRemediation
from drishti.services.remediation_service import (
    get_remediation_history_payload,
    get_remediation_summary,
    list_remediations_payload,
    serialize_remediation,
    upsert_finding_remediation,
)

router = APIRouter(tags=["remediations"])


@router.get("/remediations")
def list_remediations(
    status: str | None = Query(default=None),
    assignee: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return list_remediations_payload(
        db, status=status, assignee=assignee, priority=priority, limit=limit, offset=offset
    )


@router.get("/remediations/summary")
def remediation_summary(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return get_remediation_summary(db)


@router.get("/remediations/{finding_id}")
def get_finding_remediation(
    finding_id: int,
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding #{finding_id} not found.")
    asset = db.get(Asset, finding.asset_id)
    rem = db.query(FindingRemediation).filter_by(finding_id=finding.id).first()
    if rem is None:
        return {
            "id": None,
            "finding_id": finding.id,
            "finding_title": finding.title,
            "finding_kind": finding.kind,
            "finding_severity": finding.severity,
            "finding_risk_score": float(finding.risk_score or 0.0),
            "finding_verdict": finding.verdict,
            "finding_active": finding.status == "active" and finding.verdict in ("Applicable", "Likely"),
            "asset": asset.fqdn if asset else "",
            "remediation_action": finding.remediation_action or finding.title,
            "assignee": "",
            "owner_team": "",
            "status": "open",
            "priority": finding.severity if finding.severity in ("Critical", "High", "Medium", "Low") else "Medium",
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
    return serialize_remediation(rem, finding, asset.fqdn if asset else "")


@router.put("/remediations/{finding_id}")
def put_finding_remediation(
    finding_id: int,
    req: RemediationUpsertRequest,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("analyst"),
):
    actor = principal.actor_override if principal.actor_override else (req.actor.strip() or "analyst")
    return upsert_finding_remediation(
        db,
        finding_id,
        assignee=req.assignee,
        owner_team=req.owner_team,
        status=req.status,
        priority=req.priority,
        due_date=req.due_date,
        notes=req.notes,
        evidence_note=req.evidence_note,
        actor=actor,
    )


@router.get("/remediations/{finding_id}/history")
def get_finding_remediation_history(
    finding_id: int,
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return get_remediation_history_payload(db, finding_id)
