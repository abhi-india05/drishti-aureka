from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings, scope_org_and_domains
from drishti.core.config import Settings
from drishti.api.schemas import FeedbackRequest, FeedbackReviewRequest
from drishti.services.feedback_service import (
    get_asset_feedback_summary,
    list_feedback_records,
    review_asset_feedback,
    submit_asset_feedback,
)

router = APIRouter(tags=["feedback"])


@router.post("/feedback", status_code=201)
def submit_feedback(
    req: FeedbackRequest,
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    principal: AuthenticatedPrincipal = require_role("analyst"),
):
    org_name, domains = scope_org_and_domains(settings=cfg)
    return submit_asset_feedback(
        db,
        req,
        org_name=org_name,
        domains=domains,
        actor_override=principal.actor_override,
    )


@router.patch("/feedback/{feedback_id}/review")
def review_feedback(
    feedback_id: int,
    req: FeedbackReviewRequest,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("lead_analyst"),
):
    return review_asset_feedback(
        db,
        feedback_id,
        req,
        actor_override=principal.actor_override,
    )


@router.get("/feedback")
def list_feedback(
    asset_id: int | None = Query(default=None),
    decision: str | None = Query(default=None),
    status: str | None = Query(default=None),
    since: str | None = Query(default=None),
    until: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return list_feedback_records(
        db,
        asset_id=asset_id,
        decision=decision,
        status=status,
        since=since,
        until=until,
        limit=limit,
        offset=offset,
    )


@router.get("/assets/{asset_id}/feedback")
def get_asset_feedback(
    asset_id: int,
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return get_asset_feedback_summary(db, asset_id)
