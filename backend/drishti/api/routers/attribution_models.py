from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings, scope_org_and_domains
from drishti.core.config import Settings
from drishti.api.schemas import RetrainRequest
from drishti.engines.model_registry import (
    RetrainingUnavailableError,
    get_retraining_readiness,
    list_attribution_models,
    retrain_and_persist_attribution_model,
)

router = APIRouter(tags=["attribution_models"])


@router.post("/models/attribution/retrain")
def retrain_attribution(
    req: RetrainRequest = RetrainRequest(),
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    principal: AuthenticatedPrincipal = require_role("lead_analyst"),
):
    org_name, domains = scope_org_and_domains(settings=cfg)
    reviewer = principal.actor_override if principal.actor_override else (req.reviewer.strip() or "analyst")
    try:
        return retrain_and_persist_attribution_model(
            db,
            org_name,
            domains,
            reviewer=reviewer,
            min_feedback_samples=req.min_feedback_samples,
            min_f1=req.min_f1,
            max_ece=req.max_ece,
        )
    except RetrainingUnavailableError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/models/attribution")
def get_attribution_models(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    models = list_attribution_models(db)
    active = next((m for m in models if m["is_active"]), None)
    readiness = get_retraining_readiness(db)
    return {"active": active, "versions": models, "readiness": readiness}
