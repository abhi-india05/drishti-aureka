from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import (
    Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text, UniqueConstraint, text
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    mode: Mapped[str] = mapped_column(String(32))  # "lab" | "passive_live" | "fixture"
    status: Mapped[str] = mapped_column(String(32), default="running")
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)
    worker_owner: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    cancel_requested_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    cancel_requested_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    heartbeat_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(255))
    technique: Mapped[str] = mapped_column(String(32))  # "passive" | "active_lab"
    allowed: Mapped[bool] = mapped_column(Boolean)
    reason: Mapped[str] = mapped_column(String(255), default="ok")
    prev_hash: Mapped[str] = mapped_column(String(64))
    row_hash: Mapped[str] = mapped_column(String(64))


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    fqdn: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    dns_records: Mapped[list] = mapped_column(JSON, default=list)
    cert_info: Mapped[dict] = mapped_column(JSON, default=dict)
    infra_info: Mapped[dict] = mapped_column(JSON, default=dict)
    ports: Mapped[list] = mapped_column(JSON, default=list)
    http_meta: Mapped[dict] = mapped_column(JSON, default=dict)
    in_inventory: Mapped[bool] = mapped_column(Boolean, default=False)
    attribution_score: Mapped[float] = mapped_column(Float, default=0.0)
    attribution_expl: Mapped[list] = mapped_column(JSON, default=list)
    attribution_model_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    is_shadow: Mapped[bool] = mapped_column(Boolean, default=False)
    analyst_label: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    env: Mapped[str] = mapped_column(String(32), default="Unknown")
    env_conf: Mapped[float] = mapped_column(Float, default=0.0)
    criticality: Mapped[int] = mapped_column(Integer, default=2)
    journeys: Mapped[list] = mapped_column(JSON, default=list)
    first_seen_scan: Mapped[int] = mapped_column(Integer, index=True)
    last_seen_scan: Mapped[int] = mapped_column(Integer, index=True)
    status: Mapped[str] = mapped_column(String(16), default="active")


class Technology(Base):
    __tablename__ = "technologies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    product: Mapped[str] = mapped_column(String(128))
    vendor: Mapped[str] = mapped_column(String(128))
    version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    upstream_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    distro: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    distro_pkg_rev: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    cpe: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    category: Mapped[str] = mapped_column(String(64))
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    source_url: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    fingerprint_method: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    first_seen_scan: Mapped[int] = mapped_column(Integer)
    last_seen_scan: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="active")


class ApiEndpoint(Base):
    __tablename__ = "apis"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    api_type: Mapped[str] = mapped_column(String(32))  # REST | GraphQL | SOAP
    base_url: Mapped[str] = mapped_column(String(512))
    version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    docs_url: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    auth_type: Mapped[str] = mapped_column(String(64), default="unknown")
    exposure: Mapped[str] = mapped_column(String(32), default="public")
    documented: Mapped[bool] = mapped_column(Boolean, default=True)
    endpoints: Mapped[list] = mapped_column(JSON, default=list)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    first_seen_scan: Mapped[int] = mapped_column(Integer)
    last_seen_scan: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="active")


class CveRecord(Base):
    __tablename__ = "cves"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(128), default="")
    product: Mapped[str] = mapped_column(String(128), default="")
    description: Mapped[str] = mapped_column(Text)
    cvss: Mapped[float] = mapped_column(Float, default=0.0)
    vector: Mapped[str] = mapped_column(String(128), default="")
    epss: Mapped[float] = mapped_column(Float, default=0.0)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    configs: Mapped[list] = mapped_column(JSON, default=list)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    tech_id: Mapped[Optional[int]] = mapped_column(ForeignKey("technologies.id"), nullable=True)
    cve_id: Mapped[Optional[str]] = mapped_column(ForeignKey("cves.id"), nullable=True)
    title: Mapped[str] = mapped_column(String(255))
    in_raw_set: Mapped[bool] = mapped_column(Boolean, default=True)
    verdict: Mapped[str] = mapped_column(String(32), default="Applicable")
    signals: Mapped[dict] = mapped_column(JSON, default=dict)
    rationale: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(16), default="Medium")
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    risk_breakdown: Mapped[dict] = mapped_column(JSON, default=dict)
    compliance_tags: Mapped[list] = mapped_column(JSON, default=list)
    remediation_action: Mapped[str] = mapped_column(String(255), default="")
    first_seen_scan: Mapped[int] = mapped_column(Integer)
    last_seen_scan: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="active")


class ThirdParty(Base):
    __tablename__ = "third_parties"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    domain_pattern: Mapped[str] = mapped_column(String(255))
    category: Mapped[str] = mapped_column(String(64), default="unclassified")
    sensitivity: Mapped[int] = mapped_column(Integer, default=3)
    criticality: Mapped[int] = mapped_column(Integer, default=3)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)


class Dependency(Base):
    __tablename__ = "dependencies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    third_party_id: Mapped[int] = mapped_column(ForeignKey("third_parties.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    detail: Mapped[str] = mapped_column(String(512))
    has_sri: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.9)
    first_seen_scan: Mapped[int] = mapped_column(Integer)
    last_seen_scan: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="active")


class AttackPath(Base):
    __tablename__ = "attack_paths"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    pattern: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(255))
    nodes: Mapped[list] = mapped_column(JSON, default=list)
    likelihood: Mapped[float] = mapped_column(Float, default=0.0)
    impact: Mapped[float] = mapped_column(Float, default=0.0)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    narrative: Mapped[str] = mapped_column(Text, default="")


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    subject_type: Mapped[str] = mapped_column(String(32), index=True)
    subject_id: Mapped[int] = mapped_column(Integer, index=True)
    source: Mapped[str] = mapped_column(String(64))
    method: Mapped[str] = mapped_column(String(64))
    raw: Mapped[dict] = mapped_column(JSON, default=dict)
    weight: Mapped[float] = mapped_column(Float, default=0.8)
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ChangeEvent(Base):
    __tablename__ = "change_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    entity_type: Mapped[str] = mapped_column(String(32))
    entity_key: Mapped[str] = mapped_column(String(255))
    event_type: Mapped[str] = mapped_column(String(16))  # NEW | REMOVED | CHANGED
    diff: Mapped[dict] = mapped_column(JSON, default=dict)
    risk_delta: Mapped[float] = mapped_column(Float, default=0.0)
    significance: Mapped[str] = mapped_column(String(16), default="Medium")


class EntityObservation(Base):
    """Immutable per-scan snapshot used for accurate historical presence and state."""
    __tablename__ = "entity_observations"
    __table_args__ = (UniqueConstraint("scan_id", "entity_type", "entity_id", name="uq_entity_observation"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    entity_type: Mapped[str] = mapped_column(String(32), index=True)
    entity_id: Mapped[int] = mapped_column(Integer, index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    snapshot: Mapped[dict] = mapped_column(JSON, default=dict)


class LlmCache(Base):
    __tablename__ = "llm_cache"
    prompt_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    response: Mapped[dict] = mapped_column(JSON)
    provider: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AnalystFeedback(Base):
    """Audited analyst feedback preserving original prediction, decision, correction, and review lifecycle."""
    __tablename__ = "analyst_feedback"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    subject_type: Mapped[str] = mapped_column(String(32), default="asset", index=True)
    subject_id: Mapped[int] = mapped_column(Integer, index=True)
    entity_key: Mapped[str] = mapped_column(String(255))
    original_prediction: Mapped[str] = mapped_column(String(64), default="")
    original_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    model_version_at_prediction: Mapped[str] = mapped_column(String(64), default="")
    label: Mapped[str] = mapped_column(String(32), index=True)  # confirmed | rejected | uncertain
    corrected_label: Mapped[str] = mapped_column(String(128), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    note: Mapped[str] = mapped_column(Text, default="")
    reviewer: Mapped[str] = mapped_column(String(64), default="analyst")
    status: Mapped[str] = mapped_column(String(32), default="pending_review", index=True)  # pending_review | approved | rejected_review | superseded
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)
    finding_id: Mapped[Optional[int]] = mapped_column(ForeignKey("findings.id"), nullable=True)
    observation_id: Mapped[Optional[int]] = mapped_column(ForeignKey("entity_observations.id"), nullable=True)
    feature_snapshot: Mapped[list] = mapped_column(JSON, default=list)
    audit_log_id: Mapped[Optional[int]] = mapped_column(ForeignKey("audit_log.id"), nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class AttributionModelVersion(Base):
    """Versioned, JSON-serialised attribution models (no pickle) with dataset version & promotion gate."""
    __tablename__ = "attribution_models"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version_tag: Mapped[str] = mapped_column(String(64), unique=True)
    trained_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    dataset_version: Mapped[str] = mapped_column(String(64), default="")
    base_synthetic_count: Mapped[int] = mapped_column(Integer, default=0)
    feedback_row_count: Mapped[int] = mapped_column(Integer, default=0)
    feedback_ids: Mapped[list] = mapped_column(JSON, default=list)
    cv_strategy: Mapped[str] = mapped_column(String(64), default="StratifiedGroupKFold")
    training_params: Mapped[dict] = mapped_column(JSON, default=dict)
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    baseline_metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    threshold: Mapped[float] = mapped_column(Float, default=0.65)
    artifact_json: Mapped[dict] = mapped_column(JSON, default=dict)
    promotion_status: Mapped[str] = mapped_column(String(32), default="promoted", index=True)  # promoted | rejected
    rejection_reason: Mapped[str] = mapped_column(Text, default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    audit_log_id: Mapped[Optional[int]] = mapped_column(ForeignKey("audit_log.id"), nullable=True)


class ScanSchedule(Base):
    """Configurable recurring scan schedule (Work Package A)."""
    __tablename__ = "scan_schedules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    mode: Mapped[str] = mapped_column(String(32), default="lab")
    interval_minutes: Mapped[int] = mapped_column(Integer, default=60)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True, index=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(64), default="admin")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class NotificationPreference(Base):
    """Configurable alerting channel preferences and integration boundaries (Work Package B)."""
    __tablename__ = "notification_preferences"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    channel: Mapped[str] = mapped_column(String(32), unique=True)  # in_app | email_stub | webhook_stub | siem_stub
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    min_severity: Mapped[str] = mapped_column(String(16), default="Medium")  # Critical | High | Medium | Low
    include_entity_types: Mapped[list] = mapped_column(JSON, default=list)
    target_summary: Mapped[str] = mapped_column(String(255), default="In-app SecOps alert inbox")
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Notification(Base):
    """Deduplicated security monitoring alert with read/unread & delivery retry tracking (Work Package B)."""
    __tablename__ = "notifications"
    __table_args__ = (
        UniqueConstraint("dedup_key", "channel", name="uq_notifications_dedup_channel"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dedup_key: Mapped[str] = mapped_column(String(255), index=True)
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True, index=True)
    change_event_id: Mapped[Optional[int]] = mapped_column(ForeignKey("change_events.id"), nullable=True)
    entity_type: Mapped[str] = mapped_column(String(32), index=True)
    entity_key: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16), default="Medium", index=True)
    priority: Mapped[str] = mapped_column(String(8), default="P3")  # P1 | P2 | P3 | P4
    title: Mapped[str] = mapped_column(String(255))
    summary: Mapped[str] = mapped_column(Text, default="")
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    read_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    read_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    channel: Mapped[str] = mapped_column(String(32), default="in_app")
    delivery_status: Mapped[str] = mapped_column(String(32), default="recorded_local", index=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0)
    max_retries: Mapped[int] = mapped_column(Integer, default=3)
    last_error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class FindingRemediation(Base):
    """Remediation ownership, SLA tracking, analyst fix claim, and scan verification state (Work Package C)."""
    __tablename__ = "finding_remediations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), unique=True, index=True)
    assignee: Mapped[str] = mapped_column(String(128), default="", index=True)
    owner_team: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(32), default="open", index=True)
    priority: Mapped[str] = mapped_column(String(16), default="Medium")  # Critical | High | Medium | Low
    due_date: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True, index=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    evidence_note: Mapped[str] = mapped_column(Text, default="")
    analyst_marked_fixed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    analyst_marked_fixed_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    system_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    system_verified_scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)
    reopened_count: Mapped[int] = mapped_column(Integer, default=0)
    last_reopened_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_reopened_scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(64), default="analyst")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RemediationHistory(Base):
    """Immutable state-transition history for finding remediation & scan verification (Work Package C)."""
    __tablename__ = "remediation_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    remediation_id: Mapped[int] = mapped_column(ForeignKey("finding_remediations.id"), index=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    from_status: Mapped[str] = mapped_column(String(32))
    to_status: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(64))
    actor_type: Mapped[str] = mapped_column(String(16), default="analyst")  # analyst | system
    note: Mapped[str] = mapped_column(Text, default="")
    evidence_note: Mapped[str] = mapped_column(Text, default="")
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)
    audit_log_id: Mapped[Optional[int]] = mapped_column(ForeignKey("audit_log.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class LookalikeDomain(Base):
    """Offline/authorized CT & DNS lookalike-domain watch record with analyst review (Work Package G)."""
    __tablename__ = "lookalike_domains"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    base_domain: Mapped[str] = mapped_column(String(255), index=True)
    candidate_fqdn: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    permutation_type: Mapped[str] = mapped_column(String(64))
    similarity_score: Mapped[float] = mapped_column(Float, default=0.0)
    source: Mapped[str] = mapped_column(String(64), default="offline_ct_dns_fixture")
    ct_observed: Mapped[bool] = mapped_column(Boolean, default=False)
    dns_resolved_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(32), default="unreviewed", index=True)
    analyst_note: Mapped[str] = mapped_column(Text, default="")
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    first_seen_scan: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)
    last_seen_scan: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)
    audit_log_id: Mapped[Optional[int]] = mapped_column(ForeignKey("audit_log.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ScanLease(Base):
    """Database-backed cross-process exclusive scan reservation and worker ownership lease (v1.1 WP3/WP4)."""
    __tablename__ = "scan_leases"
    slot_name: Mapped[str] = mapped_column(String(32), primary_key=True, default="active_scan")
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)
    owner_id: Mapped[str] = mapped_column(String(128))
    acquired_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    heartbeat_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    cancel_requested_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    cancel_requested_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class SchedulerLease(Base):
    """Database-backed single-owner scheduler lease preventing multi-process duplicate ticks (v1.1 WP7)."""
    __tablename__ = "scheduler_leases"
    lease_name: Mapped[str] = mapped_column(String(64), primary_key=True, default="global_scheduler")
    owner_id: Mapped[str] = mapped_column(String(128))
    acquired_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    heartbeat_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)


class ThreatFeedSource(Base):
    """Configured threat-intelligence source with health, provenance, and freshness tracking (v1.2 WP2/WP3)."""
    __tablename__ = "threat_feed_sources"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(128))
    adapter_type: Mapped[str] = mapped_column(String(64))  # offline_fixture | cisa_kev | threatfox_public
    is_synthetic_fixture: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"), index=True)
    source_url: Mapped[str] = mapped_column(String(512), default="")
    provenance_note: Mapped[str] = mapped_column(Text, default="")
    sync_interval_minutes: Mapped[int] = mapped_column(Integer, default=360)
    status: Mapped[str] = mapped_column(String(32), default="never_synced", index=True)  # healthy | degraded | error | never_synced | disabled
    last_attempt_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_source_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    last_received_count: Mapped[int] = mapped_column(Integer, default=0)
    last_accepted_count: Mapped[int] = mapped_column(Integer, default=0)
    last_rejected_count: Mapped[int] = mapped_column(Integer, default=0)
    last_updated_count: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ThreatFeedRun(Base):
    """Immutable audit record of each threat-intelligence feed sync execution (v1.2 WP3)."""
    __tablename__ = "threat_feed_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("threat_feed_sources.id"), index=True)
    source_key: Mapped[str] = mapped_column(String(64), index=True)
    trigger_mode: Mapped[str] = mapped_column(String(32), default="manual")  # manual | scheduled | startup
    actor: Mapped[str] = mapped_column(String(64), default="system")
    status: Mapped[str] = mapped_column(String(32), default="completed")  # completed | failed | partial
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    records_received: Mapped[int] = mapped_column(Integer, default=0)
    records_accepted: Mapped[int] = mapped_column(Integer, default=0)
    records_rejected: Mapped[int] = mapped_column(Integer, default=0)
    records_updated: Mapped[int] = mapped_column(Integer, default=0)
    error_summary: Mapped[str] = mapped_column(Text, default="")


class ThreatIndicator(Base):
    """Normalized, validated Indicator of Compromise with provenance & expiry (v1.2 WP1)."""
    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("source_name", "indicator_type", "normalized_value", name="uq_ti_source_type_value"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_type: Mapped[str] = mapped_column(String(16), index=True)  # ipv4 | ipv6 | domain | url | sha256 | sha1 | md5
    normalized_value: Mapped[str] = mapped_column(String(512), index=True)
    original_value: Mapped[str] = mapped_column(String(512), default="")
    source_name: Mapped[str] = mapped_column(String(64), index=True)
    source_record_id: Mapped[str] = mapped_column(String(128), default="")
    is_synthetic_fixture: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    threat_category: Mapped[str] = mapped_column(String(128), default="unspecified", index=True)
    threat_tags: Mapped[list] = mapped_column(JSON, default=list)
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    source_published_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True, index=True)
    source_confidence: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)  # 0..100 or NULL if unavailable
    severity: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    source_reference: Mapped[str] = mapped_column(String(512), default="")
    raw_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)  # active | expired


class KevEntry(Base):
    """Normalized CISA Known Exploited Vulnerabilities catalog entry (v1.2 WP2-A)."""
    __tablename__ = "kev_entries"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(128), default="")
    product: Mapped[str] = mapped_column(String(128), default="")
    vulnerability_name: Mapped[str] = mapped_column(String(255), default="")
    short_description: Mapped[str] = mapped_column(Text, default="")
    date_added: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    due_date: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    known_ransomware_use: Mapped[str] = mapped_column(String(32), default="Unknown")
    required_action: Mapped[str] = mapped_column(Text, default="")
    source_name: Mapped[str] = mapped_column(String(64), default="cisa_kev_fixture", index=True)
    is_synthetic_fixture: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    source_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ThreatMatch(Base):
    """Evidence-backed correlation between a threat indicator/KEV entry and a Drishti entity (v1.2 WP4/WP5/WP6)."""
    __tablename__ = "threat_matches"
    __table_args__ = (
        UniqueConstraint("match_key", name="uq_threat_matches_match_key"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    match_key: Mapped[str] = mapped_column(String(255), index=True)
    indicator_id: Mapped[Optional[int]] = mapped_column(ForeignKey("threat_indicators.id"), nullable=True, index=True)
    kev_cve_id: Mapped[Optional[str]] = mapped_column(ForeignKey("kev_entries.cve_id"), nullable=True, index=True)
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id"), nullable=True, index=True)
    finding_id: Mapped[Optional[int]] = mapped_column(ForeignKey("findings.id"), nullable=True, index=True)
    third_party_id: Mapped[Optional[int]] = mapped_column(ForeignKey("third_parties.id"), nullable=True, index=True)
    technology_id: Mapped[Optional[int]] = mapped_column(ForeignKey("technologies.id"), nullable=True, index=True)
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True, index=True)
    match_category: Mapped[str] = mapped_column(String(64), index=True)
    source_name: Mapped[str] = mapped_column(String(64), index=True)
    is_synthetic_fixture: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    supporting_observation: Mapped[dict] = mapped_column(JSON, default=dict)
    explanation: Mapped[str] = mapped_column(Text, default="")
    # Strictly separated scoring concepts (WP5):
    source_confidence: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)  # NULL if source did not supply
    match_quality_score: Mapped[float] = mapped_column(Float, default=0.0)
    business_relevance_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    relevance_factors: Mapped[dict] = mapped_column(JSON, default=dict)
    freshness_status: Mapped[str] = mapped_column(String(24), default="fresh")  # fresh | aging | stale | expired
    status: Mapped[str] = mapped_column(String(24), default="active", index=True)  # active | expired
    disposition: Mapped[str] = mapped_column(String(32), default="unreviewed", index=True)  # unreviewed | confirmed | rejected | inconclusive | needs_investigation
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    review_reason: Mapped[str] = mapped_column(Text, default="")
    review_notes: Mapped[str] = mapped_column(Text, default="")
    first_matched_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_matched_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    audit_log_id: Mapped[Optional[int]] = mapped_column(ForeignKey("audit_log.id"), nullable=True)


class ThreatMatchReview(Base):
    """Immutable analyst review & disposition history for a ThreatMatch (v1.2 WP6)."""
    __tablename__ = "threat_match_reviews"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    match_id: Mapped[int] = mapped_column(ForeignKey("threat_matches.id"), index=True)
    previous_disposition: Mapped[str] = mapped_column(String(32))
    new_disposition: Mapped[str] = mapped_column(String(32))
    reviewer: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    audit_log_id: Mapped[Optional[int]] = mapped_column(ForeignKey("audit_log.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class SbomDocument(Base):
    """Ingested CycloneDX / SPDX software bill of materials linked to an Asset & Vendor (Master Phase 3)."""
    __tablename__ = "sbom_documents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    sbom_format: Mapped[str] = mapped_column(String(32))
    spec_version: Mapped[str] = mapped_column(String(32), default="")
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id"), nullable=True, index=True)
    third_party_id: Mapped[Optional[int]] = mapped_column(ForeignKey("third_parties.id"), nullable=True, index=True)
    is_synthetic_fixture: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    transitive_graph_available: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    component_count: Mapped[int] = mapped_column(Integer, default=0)
    vulnerable_count: Mapped[int] = mapped_column(Integer, default=0)
    policy_flag_count: Mapped[int] = mapped_column(Integer, default=0)
    source_note: Mapped[str] = mapped_column(Text, default="")
    ingested_by: Mapped[str] = mapped_column(String(64), default="analyst")
    ingested_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class SbomComponent(Base):
    """Normalized direct or transitive software dependency with vulnerability, license & typosquat checks (Phase 3)."""
    __tablename__ = "sbom_components"
    __table_args__ = (UniqueConstraint("sbom_id", "purl", name="uq_sbom_comp_doc_purl"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sbom_id: Mapped[int] = mapped_column(ForeignKey("sbom_documents.id"), index=True)
    asset_id: Mapped[Optional[int]] = mapped_column(ForeignKey("assets.id"), nullable=True, index=True)
    third_party_id: Mapped[Optional[int]] = mapped_column(ForeignKey("third_parties.id"), nullable=True, index=True)
    ecosystem: Mapped[str] = mapped_column(String(32), default="unknown", index=True)
    name: Mapped[str] = mapped_column(String(160), index=True)
    version: Mapped[str] = mapped_column(String(64), default="")
    purl: Mapped[str] = mapped_column(String(320), index=True)
    dependency_depth: Mapped[str] = mapped_column(String(24), default="unknown")
    parent_purl: Mapped[Optional[str]] = mapped_column(String(320), nullable=True)
    license_id: Mapped[str] = mapped_column(String(64), default="UNKNOWN")
    license_policy_risk: Mapped[str] = mapped_column(String(32), default="none", index=True)
    sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    is_typosquat_suspect: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"), index=True)
    typosquat_target: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    vuln_ids: Mapped[list] = mapped_column(JSON, default=list)
    vuln_severity: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class IntegrationConnector(Base):
    """SIEM, SOAR, ITSM & Webhook connector configuration with explicit test mode (Master Phase 6)."""
    __tablename__ = "integration_connectors"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    connector_key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(128))
    connector_type: Mapped[str] = mapped_column(String(32), index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("0"))
    test_mode: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("1"))
    target_url: Mapped[str] = mapped_column(String(512), default="")
    auth_scheme: Mapped[str] = mapped_column(String(32), default="none")
    event_schema_version: Mapped[str] = mapped_column(String(16), default="1.0")
    event_types: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(32), default="unconfigured_external")
    last_delivery_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class IntegrationDeliveryLog(Base):
    """Auditable, deduplicated SIEM/SOAR/ITSM event delivery & retry log (Master Phase 6)."""
    __tablename__ = "integration_delivery_logs"
    __table_args__ = (UniqueConstraint("connector_key", "dedup_key", name="uq_integ_delivery_conn_dedup"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    connector_key: Mapped[str] = mapped_column(String(64), index=True)
    dedup_key: Mapped[str] = mapped_column(String(255), index=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    event_schema_version: Mapped[str] = mapped_column(String(16), default="1.0")
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    signature_preview: Mapped[str] = mapped_column(String(64), default="")
    delivery_mode: Mapped[str] = mapped_column(String(32), default="local_test_receiver")
    delivery_status: Mapped[str] = mapped_column(String(32), default="delivered_test_receiver", index=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0)
    max_retries: Mapped[int] = mapped_column(Integer, default=3)
    last_error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
