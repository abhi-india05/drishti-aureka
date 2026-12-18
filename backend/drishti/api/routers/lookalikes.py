from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db
from drishti.api.schemas import LookalikeReviewRequest
from drishti.services.lookalike_service import (
    get_dns_hygiene_payload,
    list_lookalikes_payload,
    review_lookalike_domain,
)

router = APIRouter(tags=["lookalikes"])


@router.get("/lookalikes")
def list_lookalikes(
    status: str | None = Query(default=None),
    min_similarity: float | None = Query(default=None, ge=0.0, le=1.0),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return list_lookalikes_payload(
        db, status=status, min_similarity=min_similarity, limit=limit, offset=offset
    )


@router.get("/lookalikes/dns-hygiene")
def get_dns_hygiene(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return get_dns_hygiene_payload(db)


@router.patch("/lookalikes/{lookalike_id}/review")
def patch_lookalike_review(
    lookalike_id: int,
    req: LookalikeReviewRequest,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = require_role("analyst"),
):
    actor = principal.actor_override if principal.actor_override else (req.reviewer.strip() or "analyst")
    return review_lookalike_domain(db, lookalike_id, status=req.status, note=req.note, actor=actor)
