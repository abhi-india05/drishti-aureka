import logging
import threading
import time
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from drishti.core.audit_helper import append_audit_event
from drishti.core.config import Settings, get_settings
from drishti.core.coordination import release_scan_lease, renew_scan_lease
from drishti.core.models import (
    ApiEndpoint, Asset, Dependency, EntityObservation, Finding, Scan, Technology, ThirdParty,
)
from drishti.core.scope_guard import ScopeGuard
from drishti.llm.gateway import LlmGateway
from drishti.stages import (
    s01_discover,
    s02_attribute_env,
    s03_api_inventory,
    s04_tech_cve,
    s05_third_party,
    s06_risk_paths,
    s08_diff,
)
from drishti.services.lookalike_service import sync_lookalike_domains_for_scan
from drishti.services.notification_service import generate_notifications_for_scan
from drishti.services.remediation_service import reconcile_remediations_after_scan
from drishti.services.threat_intel_service import correlate_threat_intelligence
from drishti.stages.context import ScanContext

logger = logging.getLogger(__name__)


class ScanCancelledError(RuntimeError):
    """Raised when a running scan receives a cooperative cancellation signal."""


class ScanTimeoutError(TimeoutError):
    """Raised when a running scan exceeds its configured wall-clock timeout."""


def _stage_plan_for_mode(mode: str) -> list[dict]:
    """Returns the exact ordered 14-stage execution plan genuinely run by run_full_scan() for ``mode``."""
    discover_desc = {
        "lab": "Authorised lab zone transfer, mock CT logs, TLS inspection, HTTP headers, and scoped port checks.",
        "passive_live": "Passive-only CT log and DNS/HTTP/InternetDB metadata collection within signed scope.",
        "fixture": "Deterministic offline synthetic banking estate fixture ingestion (zero network calls).",
    }.get(mode, "Discovering external assets within authorised scope.")

    return [
        {"index": 1, "id": "scope_validation", "name": "Scope & Authorisation Verification", "description": "Verify HMAC-SHA256 signed scope manifest, validity window, and permitted techniques."},
        {"index": 2, "id": "s01_discover", "name": "External Asset Discovery", "description": discover_desc},
        {"index": 3, "id": "s02_attribute_env", "name": "Asset Attribution & Environment Classification", "description": "Score organisational ownership likelihood, flag shadow IT, and classify Prod/UAT/Dev/QA."},
        {"index": 4, "id": "s03_api_inventory", "name": "API & Endpoint Inventory", "description": "Identify REST, GraphQL, and SOAP endpoints, auth controls, and documentation coverage."},
        {"index": 5, "id": "s04_tech_cve", "name": "Technology Fingerprinting & CVE/OSV Assessment", "description": "Fingerprint server/SSH/JS stacks and evaluate backport-aware CVE & offline OSV applicability."},
        {"index": 6, "id": "s05_third_party", "name": "Third-Party & Supply-Chain Extraction", "description": "Map external script, CSP, CNAME, MX, and SPF vendor dependencies and SRI/DNS hygiene."},
        {"index": 7, "id": "s06_risk_paths", "name": "Risk Prioritisation & Attack Paths", "description": "Compute explainable risk scores, regulatory themes, and multi-hop attack paths."},
        {"index": 8, "id": "retire_gone_asset_findings", "name": "Stale Finding Reconciliation", "description": "Retire active asset-scoped findings belonging to hosts no longer observed."},
        {"index": 9, "id": "persist_observations", "name": "Historical Snapshot Persistence", "description": "Record immutable per-scan EntityObservation records for time travel and diffing."},
        {"index": 10, "id": "lookalike_watch", "name": "Lookalike-Domain & DNS Hygiene Watch", "description": "Match domain permutations against offline CT/DNS fixtures and exclude authorised scope."},
        {"index": 11, "id": "s08_diff", "name": "Cross-Scan Change Detection", "description": "Compare immutable snapshots against previous completed scan for asset, tech, cert, API, and risk deltas."},
        {"index": 12, "id": "remediation_reconciliation", "name": "Remediation Verification & Reopening", "description": "Promote confirmed analyst-claimed fixes to system-verified or reopen returning issues."},
        {"index": 13, "id": "threat_intel_correlation", "name": "Threat Intelligence & KEV Correlation", "description": "Correlate active IOCs and CISA KEV entries against observed assets, vendors, SBOMs, and findings."},
        {"index": 14, "id": "notification_generation", "name": "Alert Generation & Summary", "description": "Generate deduplicated local SecOps alerts and finalise scan execution metrics."},
    ]


def _init_progress_state(scan_id: int, mode: str, input_context: dict | None = None) -> dict:
    now_iso = datetime.now(timezone.utc).isoformat()
    stages = [
        {
            "index": s["index"],
            "id": s["id"],
            "name": s["name"],
            "description": s["description"],
            "status": "pending",
            "started_at": None,
            "finished_at": None,
            "duration_sec": None,
            "summary": "",
            "counts": {},
            "error": None,
        }
        for s in _stage_plan_for_mode(mode)
    ]
    return {
        "scan_id": scan_id,
        "mode": mode,
        "stage_visibility": "live_per_stage",
        "scan_status": "initialising",
        "current_stage": None,
        "total_stages": len(stages),
        "completed_stages": 0,
        "progress_percentage": 0,
        "stages": stages,
        "last_progress_update": now_iso,
        "error_details": None,
        "input_context": input_context or {},
    }


def _persist_progress(db: Session, scan_id: int, progress: dict, stats_snapshot: dict) -> None:
    """Persists honest per-stage progress into Scan.stats without altering DB schema."""
    try:
        progress["last_progress_update"] = datetime.now(timezone.utc).isoformat()
        completed = sum(1 for st in progress["stages"] if st["status"] == "completed")
        total = max(1, len(progress["stages"]))
        progress["completed_stages"] = completed
        progress["total_stages"] = total
        progress["progress_percentage"] = int(round((completed / total) * 100))
        scan_row = db.get(Scan, scan_id)
        if scan_row is not None:
            merged = dict(stats_snapshot)
            merged["progress"] = progress
            if progress.get("input_context"):
                merged["input_context"] = progress["input_context"]
            scan_row.stats = merged
            scan_row.heartbeat_at = datetime.now(timezone.utc)
            db.commit()
    except Exception as exc:
        logger.debug("Non-fatal progress persist skip for scan #%s: %s", scan_id, type(exc).__name__)


def _mark_stage_running(db: Session, scan_id: int, progress: dict, stats_snapshot: dict, stage_id: str) -> float:
    now_iso = datetime.now(timezone.utc).isoformat()
    progress["scan_status"] = "running"
    progress["current_stage"] = stage_id
    for st in progress["stages"]:
        if st["id"] == stage_id:
            st["status"] = "running"
            st["started_at"] = now_iso
            break
    _persist_progress(db, scan_id, progress, stats_snapshot)
    return time.perf_counter()


def _mark_stage_completed(
    db: Session,
    scan_id: int,
    progress: dict,
    stats_snapshot: dict,
    stage_id: str,
    t_stage: float,
    *,
    summary: str = "",
    counts: dict | None = None,
) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    dur = round(max(0.0, time.perf_counter() - t_stage), 2)
    for st in progress["stages"]:
        if st["id"] == stage_id:
            st["status"] = "completed"
            st["finished_at"] = now_iso
            st["duration_sec"] = dur
            st["summary"] = summary
            st["counts"] = counts or {}
            break
    _persist_progress(db, scan_id, progress, stats_snapshot)


def _mark_stage_terminal(progress: dict, active_stage_id: str | None, terminal_status: str, reason: str) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    progress["scan_status"] = terminal_status
    progress["error_details"] = reason
    for st in progress["stages"]:
        if st["status"] == "running" or (active_stage_id and st["id"] == active_stage_id and st["status"] == "pending"):
            st["status"] = "cancelled" if terminal_status == "cancelled" else "failed"
            st["finished_at"] = now_iso
            st["error"] = reason
        elif st["status"] == "pending":
            st["status"] = "skipped"
            st["summary"] = f"Skipped because scan {terminal_status}."
    progress["last_progress_update"] = now_iso


def _check_lifecycle(ctx: ScanContext, stage_name: str) -> None:
    if ctx.cancel_event is not None and ctx.cancel_event.is_set():
        raise ScanCancelledError(f"Scan #{ctx.scan_id} cancelled before stage {stage_name}.")
    if ctx.worker_owner:
        db_cancel = renew_scan_lease(
            ctx.db,
            scan_id=ctx.scan_id,
            owner_id=ctx.worker_owner,
            ttl_sec=ctx.lease_ttl_sec,
        )
        if db_cancel:
            raise ScanCancelledError(f"Scan #{ctx.scan_id} cancelled via database signal before stage {stage_name}.")
    if ctx.deadline_monotonic is not None and time.monotonic() > ctx.deadline_monotonic:
        raise ScanTimeoutError(f"Scan #{ctx.scan_id} exceeded timeout before stage {stage_name}.")


def _retire_findings_for_gone_assets(db: Session, scan_id: int) -> int:
    gone_asset_ids = {
        a.id for a in db.query(Asset).filter(Asset.status == "gone").all()
    }
    if not gone_asset_ids:
        return 0
    stale = (
        db.query(Finding)
        .filter(Finding.status == "active", Finding.asset_id.in_(gone_asset_ids))
        .all()
    )
    for finding in stale:
        finding.status = "gone"
        finding.last_seen_scan = scan_id
    if stale:
        db.commit()
    return len(stale)


def _persist_scan_observations(db: Session, scan_id: int) -> int:
    created = 0
    for entity_type, model in (
        ("asset", Asset), ("technology", Technology), ("api", ApiEndpoint),
        ("finding", Finding), ("dependency", Dependency),
    ):
        for entity in db.query(model).filter(model.status == "active").all():
            exists = (
                db.query(EntityObservation)
                .filter_by(scan_id=scan_id, entity_type=entity_type, entity_id=entity.id)
                .first()
            )
            if exists is not None:
                continue
            snapshot = {
                column.name: getattr(entity, column.name)
                for column in model.__table__.columns
                if column.name not in {"id"}
            }
            db.add(EntityObservation(
                scan_id=scan_id, entity_type=entity_type, entity_id=entity.id,
                snapshot=snapshot,
            ))
            created += 1

    active_tp_ids = {
        d.third_party_id
        for d in db.query(Dependency).filter(Dependency.status == "active").all()
    }
    if active_tp_ids:
        for tp in db.query(ThirdParty).filter(ThirdParty.id.in_(active_tp_ids)).all():
            exists = (
                db.query(EntityObservation)
                .filter_by(scan_id=scan_id, entity_type="third_party", entity_id=tp.id)
                .first()
            )
            if exists is not None:
                continue
            snapshot = {
                column.name: getattr(tp, column.name)
                for column in ThirdParty.__table__.columns
                if column.name not in {"id"}
            }
            db.add(EntityObservation(
                scan_id=scan_id, entity_type="third_party", entity_id=tp.id,
                snapshot=snapshot,
            ))
            created += 1
    db.commit()
    return created


def run_full_scan(
    db: Session,
    mode: str = "lab",
    settings: Settings | None = None,
    fixture_extra_forgotten: bool = False,
    *,
    existing_scan_id: int | None = None,
    worker_owner: str | None = None,
    cancel_event: threading.Event | None = None,
    timeout_sec: int | None = None,
    input_context: dict | None = None,
) -> Scan:
    cfg = settings or get_settings()
    t0 = time.perf_counter()
    deadline = (time.monotonic() + float(timeout_sec)) if timeout_sec else None

    if existing_scan_id is not None:
        scan = db.get(Scan, existing_scan_id)
        if scan is None:
            raise ValueError(f"Pre-created scan #{existing_scan_id} not found.")
        scan_id = scan.id
        owner = worker_owner or scan.worker_owner
    else:
        scan = Scan(mode=mode, status="running", stats={}, worker_owner=worker_owner)
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id
        owner = worker_owner

    in_ctx = dict(input_context or {})
    in_ctx.setdefault("mode", mode)
    progress = _init_progress_state(scan_id, mode, in_ctx)
    stats_box: dict = {"input_context": in_ctx}
    active_stage = "scope_validation"

    try:
        # Stage 1: Scope & Authorisation Verification
        t_s = _mark_stage_running(db, scan_id, progress, stats_box, "scope_validation")
        guard = ScopeGuard(cfg.scope_file, cfg.scope_secret, db)
        requested_domain = str(in_ctx.get("root_domain") or "").strip().lower().rstrip(".")
        if requested_domain:
            guard.require("scan_target_seed", requested_domain, technique="passive")
        in_ctx["scope_org"] = guard.org
        in_ctx["authorized_domains"] = list(guard.domains)
        in_ctx["permitted_techniques"] = sorted(guard.techniques)
        progress["input_context"] = in_ctx
        _mark_stage_completed(
            db, scan_id, progress, stats_box, "scope_validation", t_s,
            summary=f"HMAC-SHA256 manifest verified for {guard.org} ({len(guard.domains)} domain(s)).",
            counts={"authorized_domains": len(guard.domains)},
        )

        llm = LlmGateway(db, cfg, guard)
        ctx = ScanContext(
            scan_id=scan_id,
            mode=mode,
            db=db,
            guard=guard,
            settings=cfg,
            llm=llm,
            fixture_extra_forgotten=fixture_extra_forgotten,
            worker_owner=owner,
            lease_ttl_sec=cfg.scan_lease_ttl_sec,
            cancel_event=cancel_event,
            deadline_monotonic=deadline,
        )
        ctx.stats["input_context"] = in_ctx

        # Stage 2: s01_discover
        active_stage = "s01_discover"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        discovered = s01_discover.run(ctx)
        ctx.stats["assets_discovered"] = discovered
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Discovered {discovered} active external asset(s).", counts={"assets_discovered": discovered})

        # Stage 3: s02_attribute_env
        active_stage = "s02_attribute_env"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        s02_attribute_env.run(ctx)
        shadow_cnt = db.query(Asset).filter(Asset.status == "active", Asset.is_shadow.is_(True)).count()
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Classified environments and attributed assets ({shadow_cnt} shadow candidate(s)).", counts={"shadow_assets": shadow_cnt})

        # Stage 4: s03_api_inventory
        active_stage = "s03_api_inventory"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        apis_cnt = s03_api_inventory.run(ctx)
        ctx.stats["apis_discovered"] = apis_cnt
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Catalogued {apis_cnt} external API surface(s).", counts={"apis_discovered": apis_cnt})

        # Stage 5: s04_tech_cve
        active_stage = "s04_tech_cve"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        s04_tech_cve.run(ctx)
        funnel = ctx.stats.get("cve_funnel") or {}
        _mark_stage_completed(
            db, scan_id, progress, ctx.stats, active_stage, t_s,
            summary=f"Evaluated technologies & CVE/OSV applicability ({funnel.get('final_actionable', 0)} actionable CVE(s)).",
            counts={"raw_cve_candidates": funnel.get("raw_candidates", 0), "actionable_cves": funnel.get("final_actionable", 0)},
        )

        # Stage 6: s05_third_party
        active_stage = "s05_third_party"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        deps_cnt = s05_third_party.run(ctx)
        ctx.stats["dependencies_discovered"] = deps_cnt
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Extracted {deps_cnt} third-party vendor dependency observation(s).", counts={"dependencies_discovered": deps_cnt})

        # Stage 7: s06_risk_paths
        active_stage = "s06_risk_paths"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        s06_risk_paths.run(ctx)
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Prioritised findings (aggregate risk {ctx.stats.get('total_risk', 0.0)}).", counts={"total_risk": ctx.stats.get("total_risk", 0.0)})

        # Stage 8: retire_gone_asset_findings
        active_stage = "retire_gone_asset_findings"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        retired_cnt = _retire_findings_for_gone_assets(db, scan_id)
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Retired {retired_cnt} stale finding(s) for decommissioned assets.", counts={"retired_findings": retired_cnt})

        # Stage 9: persist_observations
        active_stage = "persist_observations"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        obs_cnt = _persist_scan_observations(db, scan_id)
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Saved {obs_cnt} immutable historical observation snapshot(s).", counts={"observations_persisted": obs_cnt})

        # Stage 10: lookalike_watch
        active_stage = "lookalike_watch"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        ll_cnt = sync_lookalike_domains_for_scan(db, scan_id=scan_id, authorized_domains=list(guard.domains), cache_dir=cfg.cache_dir)
        ctx.stats["lookalikes_tracked"] = ll_cnt
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Tracked {ll_cnt} offline lookalike domain candidate(s).", counts={"lookalikes_tracked": ll_cnt})

        # Stage 11: s08_diff
        active_stage = "s08_diff"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        s08_diff.run(ctx)
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Recorded {ctx.stats.get('changes_detected', 0)} cross-scan change event(s).", counts={"changes_detected": ctx.stats.get("changes_detected", 0)})

        # Stage 12: remediation_reconciliation
        active_stage = "remediation_reconciliation"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        rem_res = reconcile_remediations_after_scan(db, scan_id)
        ctx.stats["remediation_reconciliation"] = rem_res
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Verified {rem_res.get('verified', 0)} fix(es), reopened {rem_res.get('reopened', 0)}.", counts=rem_res)

        # Stage 13: threat_intel_correlation (fail-safe)
        active_stage = "threat_intel_correlation"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        try:
            ti_corr = correlate_threat_intelligence(db, settings=cfg, scan_id=scan_id)
            ctx.stats["threat_intel_matches"] = ti_corr["total_active_matches"]
            _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Evaluated IOCs & KEV ({ti_corr['total_active_matches']} active threat match(es)).", counts={"active_threat_matches": ti_corr["total_active_matches"]})
        except Exception as ti_exc:
            logger.warning("Post-scan threat-intel correlation skipped non-fatally: %s", type(ti_exc).__name__)
            for st in progress["stages"]:
                if st["id"] == active_stage:
                    st["status"] = "skipped"
                    st["finished_at"] = datetime.now(timezone.utc).isoformat()
                    st["summary"] = f"Skipped non-fatally ({type(ti_exc).__name__})."
            _persist_progress(db, scan_id, progress, ctx.stats)

        # Stage 14: notification_generation
        active_stage = "notification_generation"
        _check_lifecycle(ctx, active_stage)
        t_s = _mark_stage_running(db, scan_id, progress, ctx.stats, active_stage)
        notif_cnt = generate_notifications_for_scan(db, scan_id)
        ctx.stats["notifications_generated"] = notif_cnt
        _mark_stage_completed(db, scan_id, progress, ctx.stats, active_stage, t_s, summary=f"Generated {notif_cnt} deduplicated local alert(s).", counts={"notifications_generated": notif_cnt})

        ctx.stats["duration_sec"] = round(time.perf_counter() - t0, 2)
        progress["scan_status"] = "completed"
        progress["current_stage"] = None
        progress["progress_percentage"] = 100
        progress["last_progress_update"] = datetime.now(timezone.utc).isoformat()
        ctx.stats["progress"] = progress

        scan = db.get(Scan, scan_id) or scan
        scan.status = "completed"
        scan.finished_at = datetime.now(timezone.utc)
        scan.stats = ctx.stats
        db.commit()
        db.refresh(scan)
        logger.info("Scan #%s completed in %.2fs", scan_id, ctx.stats["duration_sec"], extra={"scan_id": scan_id})
        return scan
    except ScanCancelledError:
        logger.warning("Scan #%s cancellation confirmed by owning worker %s", scan_id, owner, extra={"scan_id": scan_id})
        try:
            db.rollback()
            _mark_stage_terminal(progress, active_stage, "cancelled", "Scan cancellation confirmed by owning worker.")
            cancelled_scan = db.get(Scan, scan_id)
            if cancelled_scan is not None:
                cancelled_scan.status = "cancelled"
                cancelled_scan.finished_at = datetime.now(timezone.utc)
                cancelled_scan.stats = {
                    "error_code": "scan_cancelled",
                    "error": "Scan cancellation confirmed by owning worker.",
                    "cancellation_confirmed": True,
                    "confirmed_by_worker": owner,
                    "duration_sec": round(time.perf_counter() - t0, 2),
                    "input_context": in_ctx,
                    "progress": progress,
                }
                append_audit_event(
                    db,
                    action="scan_cancelled_confirmed",
                    target=f"scan:{scan_id}",
                    technique="operator_control",
                    allowed=True,
                    reason=f"worker={owner or 'local'}; cooperative cancellation confirmed",
                    commit=False,
                )
                db.commit()
        except Exception:
            db.rollback()
        raise
    except ScanTimeoutError:
        logger.warning("Scan #%s timed out after %.2fs", scan_id, time.perf_counter() - t0, extra={"scan_id": scan_id})
        try:
            db.rollback()
            _mark_stage_terminal(progress, active_stage, "failed", "Scan exceeded maximum allowed duration.")
            timed_out = db.get(Scan, scan_id)
            if timed_out is not None:
                timed_out.status = "failed"
                timed_out.finished_at = datetime.now(timezone.utc)
                timed_out.stats = {
                    "error_code": "scan_timeout",
                    "error_type": "ScanTimeoutError",
                    "error": "Scan exceeded maximum allowed duration.",
                    "duration_sec": round(time.perf_counter() - t0, 2),
                    "input_context": in_ctx,
                    "progress": progress,
                }
                db.commit()
        except Exception:
            db.rollback()
        raise
    except Exception as exc:
        logger.exception("Scan #%s failed during mode=%s execution", scan_id, mode, extra={"scan_id": scan_id})
        try:
            db.rollback()
            safe_err = f"Scan failed in stage '{active_stage}' ({type(exc).__name__}). Check server logs for details."
            _mark_stage_terminal(progress, active_stage, "failed", safe_err)
            failed_scan = db.get(Scan, scan_id)
            if failed_scan is not None:
                failed_scan.status = "failed"
                failed_scan.finished_at = datetime.now(timezone.utc)
                failed_scan.stats = {
                    "error_code": "scan_execution_failed",
                    "error_type": type(exc).__name__,
                    "error": f"Scan failed ({type(exc).__name__}). Check server logs for details.",
                    "input_context": in_ctx,
                    "progress": progress,
                }
                db.commit()
        except Exception:
            logger.exception("Unable to persist failed status for scan #%s after rollback", scan_id)
            try:
                db.rollback()
            except Exception:
                pass
        raise
    finally:
        if owner:
            try:
                release_scan_lease(db, scan_id=scan_id, owner_id=owner)
            except Exception:
                logger.warning("Failed to release scan lease for scan #%s", scan_id)
