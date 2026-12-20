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
    wait: bool = True
    organization: str | None = Field(default=None, max_length=160)
    root_domain: str | None = Field(default=None, max_length=255)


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
    min_f1: float = Field(default=PRD_MIN_ATTRIBUTION_F1, ge=PRD_MIN_ATTRIBUTION_F1, le=1.0)
    max_ece: float = Field(default=PRD_MAX_CALIBRATION_ECE, ge=0.0, le=PRD_MAX_CALIBRATION_ECE)


class ScheduleCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    mode: Literal["lab", "passive_live", "fixture"] = "lab"
    interval_minutes: int = Field(default=60, ge=1, le=10080)
    enabled: bool = True


class ScheduleUpdateRequest(BaseModel):
    mode: Literal["lab", "passive_live", "fixture"] | None = None
    interval_minutes: int | None = Field(default=None, ge=1, le=10080)
    enabled: bool | None = None


class NotificationReadRequest(BaseModel):
    is_read: bool = True


class NotificationPreferenceUpdateRequest(BaseModel):
    enabled: bool = True
    min_severity: Literal["Low", "Medium", "High", "Critical"] = "Medium"
    include_entity_types: list[str] = Field(default_factory=list, max_length=20)
    target_summary: str | None = Field(default=None, max_length=255)


class RemediationUpsertRequest(BaseModel):
    assignee: str | None = Field(default=None, max_length=128)
    owner_team: str | None = Field(default=None, max_length=128)
    status: str | None = Field(default=None, max_length=32)
    priority: Literal["Critical", "High", "Medium", "Low"] | None = None
    due_date: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=2000)
    evidence_note: str | None = Field(default=None, max_length=2000)
    actor: str = Field(default="analyst", max_length=64)


class LookalikeReviewRequest(BaseModel):
    status: Literal["unreviewed", "benign", "confirmed_threat", "monitoring"]
    note: str = Field(default="", max_length=500)
    reviewer: str = Field(default="analyst", max_length=64)


class NaturalLanguageQueryRequest(BaseModel):
    question: str = Field(min_length=1, max_length=400)
    scan_id: int | None = None
    scan: int | None = None
    limit: int = Field(default=50, ge=1, le=100)


class ThreatFeedConfigUpdateRequest(BaseModel):
    enabled: bool | None = None
    sync_interval_minutes: int | None = Field(default=None, ge=15, le=10080)


class ThreatFeedSyncRequest(BaseModel):
    source_key: str | None = Field(default=None, max_length=64)
    correlate: bool = True


class ThreatMatchReviewRequest(BaseModel):
    disposition: Literal["confirmed", "rejected", "inconclusive", "needs_investigation"]
    reason: str = Field(default="", max_length=500)
    notes: str = Field(default="", max_length=1000)
    reviewer: str = Field(default="analyst", max_length=64)


class SbomIngestRequest(BaseModel):
    payload: dict
    asset_id: int | None = None
    third_party_id: int | None = None
    name_override: str | None = Field(default=None, max_length=160)


class IntegrationConfigUpdateRequest(BaseModel):
    enabled: bool | None = None
    test_mode: bool | None = None
    target_url: str | None = Field(default=None, max_length=512)
    event_types: list[str] | None = Field(default=None, max_length=20)


class IntegrationTestDispatchRequest(BaseModel):
    event_type: str = Field(default="threat_match.created", max_length=64)
    entity_type: str = Field(default="asset", max_length=32)
    entity_key: str = Field(default="legacy.demobank.test", max_length=255)
    severity: Literal["Critical", "High", "Medium", "Low"] = "High"
    summary: str = Field(default="Synthetic integration test event from Drishti Ops console", max_length=320)
    dedup_key: str | None = Field(default=None, max_length=255)


class ScopeValidateRequest(BaseModel):
    manifest_yaml: str | None = Field(default=None, max_length=32000)
    root_domain: str | None = Field(default=None, max_length=255)
    mode: Literal["lab", "passive_live", "fixture"] = "passive_live"
