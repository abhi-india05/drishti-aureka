"""Pydantic request models and query allow-list types for the Drishti HTTP API."""

from typing import Literal
from pydantic import BaseModel, Field

from drishti.engines.attribution import PRD_MAX_CALIBRATION_ECE, PRD_MIN_ATTRIBUTION_F1
from drishti.engines.model_registry import DEFAULT_MIN_FEEDBACK_FOR_RETRAIN

API_SORT_FIELDS = Literal["risk_score", "auth_type", "env", "api_type", "documented", "confidence"]
SORT_DIRECTIONS = Literal["asc", "desc"]


class ScanRequest(BaseModel):
    mode: Literal["lab", "passive_live", "fixture"] = "lab"
    fixture_extra_forgotten: bool = False
    wait: bool = True  # True -> synchronous 200 (default); False -> background worker 202 Accepted


class FeedbackRequest(BaseModel):
    asset_id: int
    label: Literal["confirmed", "rejected", "uncertain"]
    corrected_label: str = Field(default="", max_length=128)
    reason: str = Field(default="", max_length=300)
    note: str = Field(default="", max_length=500)
    reviewer: str = Field(default="analyst", max_length=64)
    status: Literal["pending_review", "approved"] = "pending_review"
    scan_id: int | None = None
    finding_id: int | None = None
    observation_id: int | None = None


class FeedbackReviewRequest(BaseModel):
    status: Literal["approved", "rejected_review"]
    reviewer: str = Field(default="lead-analyst", max_length=64)
    note: str = Field(default="", max_length=300)


class RetrainRequest(BaseModel):
    reviewer: str = Field(default="analyst", max_length=64)
    min_feedback_samples: int = Field(default=DEFAULT_MIN_FEEDBACK_FOR_RETRAIN, ge=1, le=100)
    # SEC-11 fix: callers may request STRICTER thresholds but can NEVER weaken PRD M2/M11 floors
    min_f1: float = Field(default=PRD_MIN_ATTRIBUTION_F1, ge=PRD_MIN_ATTRIBUTION_F1, le=1.0)
    max_ece: float = Field(default=PRD_MAX_CALIBRATION_ECE, ge=0.0, le=PRD_MAX_CALIBRATION_ECE)
