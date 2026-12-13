from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal
import yaml
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from drishti.bench.evaluate import run_benchmark
from drishti.core.audit_helper import append_audit_event
from drishti.core.config import get_settings
from drishti.core.db import get_db, get_session_factory
from drishti.core.recovery import reconcile_interrupted_scans
from drishti.core.models import (
    AnalystFeedback, ApiEndpoint, Asset, AttackPath, AttributionModelVersion,
    AuditLog, ChangeEvent, CveRecord, Dependency, EntityObservation, Evidence,
    Finding, Scan, Technology, ThirdParty,
)
from drishti.core.scope_guard import verify_audit_chain
from drishti.engines.attribution import PRD_MAX_CALIBRATION_ECE, PRD_MIN_ATTRIBUTION_F1
from drishti.engines.graph_risk import build_attack_surface_graph, compute_vendor_blast_radius
from drishti.engines.model_registry import (
    DEFAULT_MIN_FEEDBACK_FOR_RETRAIN,
    RetrainingUnavailableError,
    compute_asset_feature_vectors,
    get_retraining_readiness,
    list_attribution_models,
    retrain_and_persist_attribution_model,
)
from drishti.stages.orchestrator import run_full_scan

import os


def _should_reconcile_on_startup() -> bool:
    """Reconcile orphaned scans only for a real (container/CLI) startup.

    Test processes import this module and may also run the real app; mutating the
    developer's configured database during a host test run would be destructive,
    so reconciliation is allowed only when *not* running under pytest and not
    explicitly disabled via ``DRISHTI_RECONCILE_ON_STARTUP=0``.
    """
    if os.getenv("DRISHTI_RECONCILE_ON_STARTUP", "1").strip().lower() in {"0", "false", "no"}:
        return False
    return "PYTEST_CURRENT_TEST" not in os.environ and "pytest" not in os.environ.get("_", "")


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    if _should_reconcile_on_startup():
        try:
            factory = get_session_factory()
            with factory() as db:
                result = reconcile_interrupted_scans(db)
            if result["reconciled"]:
                print(
                    f"[recovery] reconciled {result['reconciled']} interrupted scan(s): "
                    f"{result['scan_ids']}"
                )
        except Exception as exc:  # never block startup on recovery
            print(f"[recovery] startup reconciliation skipped: {type(exc).__name__}: {exc}")
    yield


app = FastAPI(
    title="Drishti EASM & Supply Chain Intelligence API",
    version="1.0.0",
    lifespan=_lifespan,
)

# NOTE (P0 known limitation preserved): Local-only prototype API without user auth/CORS lock.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    mode: str = "lab"
    fixture_extra_forgotten: bool = False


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
    min_f1: float = Field(default=PRD_MIN_ATTRIBUTION_F1, ge=0.0, le=1.0)
    max_ece: float = Field(default=PRD_MAX_CALIBRATION_ECE, ge=0.0, le=1.0)


def _active_at_scan(query, model, scan_id: int | None):
    """Return entity objects materialised from the selected scan's immutable snapshot."""
    if scan_id is None:
        return query.filter(model.status == "active").all()
    entity_type = {
        Asset: "asset", Technology: "technology", ApiEndpoint: "api",
        Finding: "finding", Dependency: "dependency",
    }.get(model)
    if not entity_type:
        return query.filter(model.status == "active").all()
    observations = (
        query.session.query(EntityObservation)
        .filter(
            EntityObservation.scan_id == scan_id,
            EntityObservation.entity_type == entity_type,
        )
        .all()
    )
    return [model(id=o.entity_id, **(o.snapshot or {})) for o in observations]


def _scope_org_and_domains() -> tuple[str, list[str]]:
    cfg = get_settings()
    if cfg.scope_file.exists():
        try:
            data = yaml.safe_load(cfg.scope_file.read_text(encoding="utf-8")) or {}
            org = str(data.get("org") or "Demo Bank Ltd")
            domains = [str(d).lower().lstrip(".") for d in data.get("domains", []) if d]
            if domains:
                return org, domains
        except Exception:
            pass
    return "Demo Bank Ltd", ["demobank.test"]


def _serialize_feedback(r: AnalystFeedback) -> dict:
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


def _apply_approved_feedback_to_asset(db: Session, asset: Asset, label: str) -> None:
    asset.analyst_label = label
    if label == "confirmed":
        asset.in_inventory = True
        asset.is_shadow = False
        db.query(Finding).filter(
            Finding.asset_id == asset.id,
            Finding.kind == "shadow_asset",
            Finding.status == "active",
        ).update({Finding.status: "gone"})
    elif label == "rejected":
        asset.is_shadow = False
        db.query(Finding).filter(
            Finding.asset_id == asset.id,
            Finding.kind == "shadow_asset",
            Finding.status == "active",
        ).update({Finding.status: "gone"})
    # label == "uncertain" keeps existing inventory/shadow visibility for follow-up review


@app.get("/health")
def health():
    return {"status": "ok", "service": "drishti-api"}


@app.post("/scans")
def trigger_scan(req: ScanRequest, db: Session = Depends(get_db)):
    scan = run_full_scan(db, mode=req.mode, fixture_extra_forgotten=req.fixture_extra_forgotten)
    return {"scan_id": scan.id, "mode": scan.mode, "status": scan.status, "stats": scan.stats}


@app.get("/scans")
def list_scans(db: Session = Depends(get_db)):
    scans = db.query(Scan).order_by(Scan.id.desc()).all()
    return [
        {
            "id": s.id, "mode": s.mode, "status": s.status,
            "started_at": s.started_at.isoformat(), "stats": s.stats,
        }
        for s in scans
    ]


@app.get("/overview")
def get_overview(scan_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    scans = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).all()
    if not scans:
        return {"empty": True, "message": "No scans executed yet. Click 'Run Scan' to begin."}

    target_scan = next((s for s in scans if s.id == scan_id), scans[0]) if scan_id else scans[0]
    sid = target_scan.id

    assets = _active_at_scan(db.query(Asset), Asset, sid)
    findings = _active_at_scan(db.query(Finding), Finding, sid)
    apis = _active_at_scan(db.query(ApiEndpoint), ApiEndpoint, sid)
    tps = db.query(ThirdParty).all()
    changes = db.query(ChangeEvent).filter(ChangeEvent.scan_id == sid).all()

    actionable = [f for f in findings if f.verdict in ("Applicable", "Likely")]
    total_risk = round(sum(f.risk_score for f in actionable), 1)

    remed_map: dict[str, dict] = defaultdict(lambda: {"action": "", "risk_removed": 0.0, "finding_count": 0, "compliance": set()})
    for f in actionable:
        act = f.remediation_action or f.title
        remed_map[act]["action"] = act
        remed_map[act]["risk_removed"] = round(remed_map[act]["risk_removed"] + f.risk_score, 1)
        remed_map[act]["finding_count"] += 1
        remed_map[act]["compliance"].update(f.compliance_tags or [])

    fix_first = sorted(
        [
            {
                "action": v["action"],
                "risk_removed": v["risk_removed"],
                "risk_share_pct": round(100.0 * v["risk_removed"] / max(1.0, total_risk), 1),
                "finding_count": v["finding_count"],
                "compliance": sorted(v["compliance"]),
            }
            for v in remed_map.values()
        ],
        key=lambda x: x["risk_removed"],
        reverse=True,
    )[:6]

    asset_map = {a.id: a.fqdn for a in assets}
    top_risks = sorted(actionable, key=lambda f: f.risk_score, reverse=True)[:6]

    return {
        "scan_id": sid,
        "mode": target_scan.mode,
        "kpis": {
            "total_risk": total_risk,
            "risk_delta": (target_scan.stats or {}).get("risk_delta_since_prev", 0.0),
            "assets": len(assets),
            "shadow_assets": sum(1 for a in assets if a.is_shadow),
            "nonprod_exposed": sum(1 for a in assets if a.env not in ("Production", "Unknown")),
            "apis": len(apis),
            "undocumented_apis": sum(1 for x in apis if not x.documented),
            "actionable_findings": len(actionable),
            "third_parties": len(tps),
        },
        "cve_funnel": (target_scan.stats or {}).get("cve_funnel", {}),
        "top_risks": [
            {
                "id": f.id, "title": f.title, "asset": asset_map.get(f.asset_id, ""),
                "kind": f.kind, "severity": f.severity, "risk_score": f.risk_score,
                "confidence": f.confidence, "compliance_tags": f.compliance_tags,
            }
            for f in top_risks
        ],
        "fix_first": fix_first,
        "recent_changes": [
            {
                "id": c.id, "entity_type": c.entity_type, "entity_key": c.entity_key,
                "event_type": c.event_type, "risk_delta": c.risk_delta, "significance": c.significance,
                "diff": c.diff,
            }
            for c in changes
        ],
    }


@app.get("/assets")
def list_assets(scan_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    assets = sorted(_active_at_scan(db.query(Asset), Asset, scan_id), key=lambda a: a.criticality, reverse=True)
    return [
        {
            "id": a.id, "fqdn": a.fqdn, "ip": a.ip, "env": a.env, "env_conf": a.env_conf,
            "in_inventory": a.in_inventory, "is_shadow": a.is_shadow,
            "attribution_score": a.attribution_score, "attribution_expl": a.attribution_expl,
            "attribution_model_version": a.attribution_model_version or "synthetic-baseline",
            "analyst_label": a.analyst_label, "criticality": a.criticality, "journeys": a.journeys,
            "infra_info": a.infra_info, "ports": a.ports, "cert_info": a.cert_info,
        }
        for a in assets
    ]


@app.post("/feedback", status_code=201)
def submit_feedback(req: FeedbackRequest, db: Session = Depends(get_db)):
    asset = db.get(Asset, req.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    reviewer = req.reviewer.strip() or "analyst"
    note = req.note.strip()
    reason = req.reason.strip()
    corrected_label = req.corrected_label.strip()

    # Cross-entity referential validation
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

    # Prevent accidental duplicate active feedback submissions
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

    # Capture original prediction & frozen attribution feature vector without modifying historical records
    original_prediction = (
        "owned_shadow" if asset.is_shadow else ("owned_inventory" if asset.in_inventory else "unattributed")
    )
    original_confidence = float(asset.attribution_score or 0.0)
    model_version = asset.attribution_model_version or "synthetic-baseline"

    active_assets = db.query(Asset).filter(Asset.status == "active").all()
    if all(a.id != asset.id for a in active_assets):
        active_assets.append(asset)
    org_name, domains = _scope_org_and_domains()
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

    # Only approved feedback mutates active inventory flags; raw pending_review feedback stays isolated
    if req.status == "approved":
        _apply_approved_feedback_to_asset(db, asset, req.label)

    db.commit()
    db.refresh(fb_row)
    return _serialize_feedback(fb_row)


@app.patch("/feedback/{feedback_id}/review")
def review_feedback(feedback_id: int, req: FeedbackReviewRequest, db: Session = Depends(get_db)):
    fb_row = db.get(AnalystFeedback, feedback_id)
    if not fb_row:
        raise HTTPException(status_code=404, detail="Feedback record not found")
    if fb_row.status == "superseded":
        raise HTTPException(status_code=409, detail="Superseded feedback cannot be re-reviewed.")
    if fb_row.status == req.status:
        raise HTTPException(status_code=409, detail=f"Feedback #{feedback_id} is already '{req.status}'.")

    reviewer = req.reviewer.strip() or "lead-analyst"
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
            _apply_approved_feedback_to_asset(db, asset, fb_row.label)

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
    return _serialize_feedback(fb_row)


@app.get("/feedback")
def list_feedback(
    asset_id: int | None = Query(default=None),
    decision: str | None = Query(default=None),
    status: str | None = Query(default=None),
    since: str | None = Query(default=None),
    until: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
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
        "items": [_serialize_feedback(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@app.get("/assets/{asset_id}/feedback")
def get_asset_feedback(asset_id: int, db: Session = Depends(get_db)):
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
        "items": [_serialize_feedback(r) for r in rows],
        "total": len(rows),
    }


@app.post("/models/attribution/retrain")
def retrain_attribution(req: RetrainRequest = RetrainRequest(), db: Session = Depends(get_db)):
    org_name, domains = _scope_org_and_domains()
    reviewer = req.reviewer.strip() or "analyst"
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


@app.get("/models/attribution")
def get_attribution_models(db: Session = Depends(get_db)):
    models = list_attribution_models(db)
    active = next((m for m in models if m["is_active"]), None)
    readiness = get_retraining_readiness(db)
    return {"active": active, "versions": models, "readiness": readiness}


API_SORT_FIELDS = Literal["risk_score", "auth_type", "env", "api_type", "documented", "confidence"]
SORT_DIRECTIONS = Literal["asc", "desc"]


@app.get("/apis")
def list_apis(
    scan_id: int | None = Query(default=None),
    sort_by: API_SORT_FIELDS = Query(default="risk_score"),
    sort_dir: SORT_DIRECTIONS = Query(default="desc"),
    env: str | None = Query(default=None),
    auth_type: str | None = Query(default=None),
    api_type: str | None = Query(default=None),
    documented: bool | None = Query(default=None),
    db: Session = Depends(get_db),
):
    apis = _active_at_scan(db.query(ApiEndpoint), ApiEndpoint, scan_id)
    asset_map = {a.id: a for a in _active_at_scan(db.query(Asset), Asset, scan_id)}

    rows = [
        {
            "id": x.id,
            "asset": asset_map[x.asset_id].fqdn if x.asset_id in asset_map else "",
            "env": asset_map[x.asset_id].env if x.asset_id in asset_map else "Unknown",
            "api_type": x.api_type,
            "base_url": x.base_url,
            "version": x.version,
            "docs_url": x.docs_url,
            "auth_type": x.auth_type,
            "exposure": x.exposure,
            "documented": bool(x.documented),
            "endpoints": x.endpoints,
            "risk_score": float(x.risk_score or 0.0),
            "confidence": float(x.confidence or 0.0),
        }
        for x in apis
    ]

    if env:
        env_norm = env.strip().lower()
        rows = [r for r in rows if str(r["env"]).lower() == env_norm]
    if auth_type:
        auth_norm = auth_type.strip().lower()
        rows = [r for r in rows if str(r["auth_type"]).lower() == auth_norm]
    if api_type:
        type_norm = api_type.strip().lower()
        rows = [r for r in rows if str(r["api_type"]).lower() == type_norm]
    if documented is not None:
        rows = [r for r in rows if r["documented"] is documented]

    # Deterministic two-pass stable sort: secondary tie-breaker (-risk_score, id), then primary sort_by
    rows.sort(key=lambda r: (-r["risk_score"], r["id"]))
    key_extractors = {
        "risk_score": lambda r: r["risk_score"],
        "auth_type": lambda r: str(r["auth_type"]).lower(),
        "env": lambda r: str(r["env"]).lower(),
        "api_type": lambda r: str(r["api_type"]).lower(),
        "documented": lambda r: 1 if r["documented"] else 0,
        "confidence": lambda r: r["confidence"],
    }
    rows.sort(key=key_extractors[sort_by], reverse=(sort_dir == "desc"))
    return rows


@app.get("/changes")
def list_changes(
    scan_id: int | None = Query(default=None),
    entity_type: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    target_scan = None
    if scan_id is not None:
        target_scan = db.get(Scan, scan_id)
        if target_scan is None:
            raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found")
    else:
        target_scan = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).first()
        if target_scan is None:
            return []

    q = db.query(ChangeEvent).filter(ChangeEvent.scan_id == target_scan.id)
    if entity_type:
        q = q.filter(ChangeEvent.entity_type == entity_type.strip().lower())
    rows = q.order_by(ChangeEvent.id.desc()).all()
    fallback_ts = target_scan.finished_at.isoformat() if target_scan.finished_at else target_scan.started_at.isoformat()
    return [
        {
            "id": c.id,
            "scan_id": c.scan_id,
            "entity_type": c.entity_type,
            "entity_key": c.entity_key,
            "event_type": c.event_type,
            "diff": c.diff or {},
            "risk_delta": c.risk_delta,
            "significance": c.significance,
            "observed_at": (c.diff or {}).get("observed_at") or fallback_ts,
        }
        for c in rows
    ]


@app.get("/vulnerabilities")
def list_vulnerabilities(scan_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    findings = sorted(_active_at_scan(db.query(Finding), Finding, scan_id), key=lambda a: a.risk_score, reverse=True)
    asset_map = {a.id: a.fqdn for a in _active_at_scan(db.query(Asset), Asset, scan_id)}
    cve_map = {c.id: c for c in db.query(CveRecord).all()}
    tech_map = {t.id: t for t in db.query(Technology).all()}
    return [
        {
            "id": f.id, "kind": f.kind, "asset": asset_map.get(f.asset_id, ""),
            "technology": f"{tech_map[f.tech_id].product} {tech_map[f.tech_id].version}" if f.tech_id in tech_map else "-",
            "cve_id": f.cve_id, "title": f.title, "verdict": f.verdict,
            "cvss": cve_map[f.cve_id].cvss if f.cve_id in cve_map else None,
            "epss": cve_map[f.cve_id].epss if f.cve_id in cve_map else None,
            "kev": cve_map[f.cve_id].kev if f.cve_id in cve_map else False,
            "severity": f.severity, "risk_score": f.risk_score, "confidence": f.confidence,
            "rationale": f.rationale, "signals": f.signals, "risk_breakdown": f.risk_breakdown,
            "osv_id": (f.signals or {}).get("osv_id"),
            "osv_aliases": (f.signals or {}).get("osv_aliases", []),
            "affected_ranges": (f.signals or {}).get("affected_ranges", []),
            "source_url": (f.signals or {}).get("source_url") or (tech_map[f.tech_id].source_url if f.tech_id in tech_map else None),
            "fingerprint_method": (f.signals or {}).get("fingerprint_method") or (tech_map[f.tech_id].fingerprint_method if f.tech_id in tech_map else None),
            "compliance_tags": f.compliance_tags, "remediation_action": f.remediation_action,
        }
        for f in findings
    ]


@app.get("/third-parties")
def list_third_parties(db: Session = Depends(get_db)):
    tps = db.query(ThirdParty).order_by(ThirdParty.risk_score.desc()).all()
    deps = db.query(Dependency).filter(Dependency.status == "active").all()
    asset_map = {a.id: a.fqdn for a in db.query(Asset).all()}
    res = []
    for t in tps:
        t_deps = [d for d in deps if d.third_party_id == t.id]
        res.append({
            "id": t.id, "name": t.name, "category": t.category,
            "sensitivity": t.sensitivity, "criticality": t.criticality, "risk_score": t.risk_score,
            "dependencies": [
                {"id": d.id, "asset": asset_map.get(d.asset_id, ""), "kind": d.kind, "detail": d.detail, "has_sri": d.has_sri, "confidence": d.confidence}
                for d in t_deps
            ],
        })
    return res


@app.get("/third-parties/{vendor_id}/blast-radius")
def vendor_blast_radius(vendor_id: int, db: Session = Depends(get_db)):
    assets = db.query(Asset).filter(Asset.status == "active").all()
    techs = db.query(Technology).filter(Technology.status == "active").all()
    findings = db.query(Finding).filter(Finding.status == "active").all()
    apis = db.query(ApiEndpoint).filter(ApiEndpoint.status == "active").all()
    tps = db.query(ThirdParty).all()
    deps = db.query(Dependency).filter(Dependency.status == "active").all()
    G, _ = build_attack_surface_graph("Demo Bank Ltd", assets, techs, findings, apis, tps, deps, [])
    return compute_vendor_blast_radius(G, vendor_id, assets, findings)


@app.get("/graph")
def get_graph(scan_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    scans = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).all()
    sid = scan_id or (scans[0].id if scans else None)
    assets = _active_at_scan(db.query(Asset), Asset, sid)
    techs = _active_at_scan(db.query(Technology), Technology, sid)
    findings = _active_at_scan(db.query(Finding), Finding, sid)
    apis = _active_at_scan(db.query(ApiEndpoint), ApiEndpoint, sid)
    tps = db.query(ThirdParty).all()
    deps = _active_at_scan(db.query(Dependency), Dependency, sid)
    paths = db.query(AttackPath).filter(AttackPath.scan_id == sid).all() if sid else []

    _, cy = build_attack_surface_graph("Demo Bank Ltd", assets, techs, findings, apis, tps, deps, paths)
    return {
        "graph": cy,
        "attack_paths": [
            {
                "id": p.id, "pattern": p.pattern, "title": p.title,
                "nodes": p.nodes, "score": p.score, "narrative": p.narrative,
            }
            for p in paths
        ],
    }


@app.get("/evidence/{subject_type}/{subject_id}")
def get_evidence(subject_type: str, subject_id: int, db: Session = Depends(get_db)):
    rows = (
        db.query(Evidence)
        .filter(Evidence.subject_type == subject_type, Evidence.subject_id == subject_id)
        .order_by(Evidence.id.desc())
        .all()
    )
    return [
        {
            "id": e.id, "source": e.source, "method": e.method,
            "weight": e.weight, "raw": e.raw, "observed_at": e.observed_at.isoformat(),
        }
        for e in rows
    ]


@app.get("/bench")
def get_benchmarks(db: Session = Depends(get_db)):
    return run_benchmark(db, get_settings().lab_dir)


@app.get("/audit")
def get_audit(db: Session = Depends(get_db)):
    cfg = get_settings()
    chain = verify_audit_chain(db)
    logs = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(100).all()
    # Redact signature field in scope manifest response so cryptographic HMAC material is never leaked
    sanitized_manifest = ""
    if cfg.scope_file.exists():
        try:
            data = yaml.safe_load(cfg.scope_file.read_text(encoding="utf-8")) or {}
            if "signature" in data and data["signature"]:
                data["signature"] = "<hmac-sha256-verified>"
            sanitized_manifest = yaml.safe_dump(data, sort_keys=False)
        except Exception:
            sanitized_manifest = ""
    return {
        "scope_manifest": sanitized_manifest,
        "audit_chain": chain,
        "logs": [
            {
                "id": r.id, "ts": r.ts.isoformat(), "action": r.action,
                "target": r.target, "technique": r.technique, "allowed": r.allowed,
                "reason": r.reason, "hash": r.row_hash[:16],
            }
            for r in logs
        ],
    }
