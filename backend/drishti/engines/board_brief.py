"""One-page Executive Board Brief generator (FR-6.7 / I-8).

Builds a deterministic, evidence-backed executive summary strictly from persisted
Drishti scan snapshots — works 100% offline with zero LLM dependency. Optional
LLM prose enhancement uses the existing cached LlmGateway only when explicitly
requested and configured, never sending secrets or raw scraped bodies externally.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from drishti.core.config import Settings, get_settings
from drishti.core.models import (
    ApiEndpoint, Asset, AttackPath, ChangeEvent, Dependency,
    EntityObservation, Evidence, Finding, Scan, Technology, ThirdParty,
)
from drishti.core.scope_guard import ScopeGuard, verify_audit_chain
from drishti.engines.compliance import (
    REGULATORY_DISCLAIMER,
    load_compliance_config,
    normalize_compliance_tags,
    summarize_regulatory_themes,
)
from drishti.llm.gateway import LlmGateway


def _load_scan_entities(db: Session, scan_id: int) -> dict:
    """Loads strictly scan-scoped immutable observations for a completed scan."""
    def load_obs(model, etype: str):
        rows = (
            db.query(EntityObservation)
            .filter_by(scan_id=scan_id, entity_type=etype)
            .all()
        )
        return [model(id=r.entity_id, **(r.snapshot or {})) for r in rows]

    assets = load_obs(Asset, "asset")
    techs = load_obs(Technology, "technology")
    apis = load_obs(ApiEndpoint, "api")
    findings = load_obs(Finding, "finding")
    deps = load_obs(Dependency, "dependency")
    tps = load_obs(ThirdParty, "third_party")

    third_party_historical = bool(tps) or not bool(deps)
    if not tps and deps:
        # Pre-Day-4 scan fallback: include ONLY vendors referenced in this scan's dependencies
        dep_tp_ids = {d.third_party_id for d in deps}
        tps = db.query(ThirdParty).filter(ThirdParty.id.in_(dep_tp_ids)).all()

    paths = db.query(AttackPath).filter(AttackPath.scan_id == scan_id).order_by(AttackPath.score.desc()).all()
    changes = db.query(ChangeEvent).filter(ChangeEvent.scan_id == scan_id).order_by(ChangeEvent.id.desc()).all()

    return {
        "assets": assets,
        "technologies": techs,
        "apis": apis,
        "findings": findings,
        "dependencies": deps,
        "third_parties": tps,
        "third_party_historical": third_party_historical,
        "attack_paths": paths,
        "changes": changes,
    }


def build_board_brief(
    db: Session,
    *,
    scan: Scan,
    is_historical: bool,
    org_name: str = "Demo Bank Ltd",
    settings: Settings | None = None,
    include_llm: bool = False,
) -> dict:
    cfg = settings or get_settings()
    comp_cfg = load_compliance_config(cfg.cache_dir)
    data = _load_scan_entities(db, scan.id)

    assets = data["assets"]
    findings = data["findings"]
    apis = data["apis"]
    deps = data["dependencies"]
    tps = data["third_parties"]
    paths = data["attack_paths"]
    changes = data["changes"]

    asset_by_id = {a.id: a for a in assets}
    actionable = [f for f in findings if f.verdict in ("Applicable", "Likely")]
    suppressed = [f for f in findings if f.verdict in ("Not applicable", "Unlikely")]
    total_risk = round(sum(float(f.risk_score or 0.0) for f in actionable), 1)

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in actionable:
        sev = str(f.severity or "Medium")
        if sev in severity_counts:
            severity_counts[sev] += 1

    # Business journeys affected (derived strictly from scan assets & actionable findings)
    journey_map: dict[str, dict] = defaultdict(lambda: {"journey": "", "assets": set(), "finding_count": 0, "critical_high": 0, "risk_sum": 0.0})
    for a in assets:
        for j in (a.journeys or []):
            journey_map[j]["journey"] = j
            journey_map[j]["assets"].add(a.fqdn)
    for f in actionable:
        a = asset_by_id.get(f.asset_id)
        if not a:
            continue
        for j in (a.journeys or []):
            journey_map[j]["journey"] = j
            journey_map[j]["assets"].add(a.fqdn)
            journey_map[j]["finding_count"] += 1
            if f.severity in ("Critical", "High"):
                journey_map[j]["critical_high"] += 1
            journey_map[j]["risk_sum"] = round(journey_map[j]["risk_sum"] + float(f.risk_score or 0.0), 1)

    affected_journeys = sorted(
        [
            {
                "journey": v["journey"],
                "asset_count": len(v["assets"]),
                "finding_count": v["finding_count"],
                "critical_high_count": v["critical_high"],
                "risk_sum": v["risk_sum"],
            }
            for v in journey_map.values()
            if v["finding_count"] > 0
        ],
        key=lambda x: (-x["risk_sum"], -x["critical_high_count"], x["journey"]),
    )[:5]

    # Top third-party & supply-chain risks
    tp_dep_assets: dict[int, set[str]] = defaultdict(set)
    tp_missing_sri: dict[int, int] = defaultdict(int)
    for d in deps:
        a = asset_by_id.get(d.asset_id)
        if a:
            tp_dep_assets[d.third_party_id].add(a.fqdn)
        if d.kind == "script" and d.has_sri is False:
            tp_missing_sri[d.third_party_id] += 1

    top_third_parties = sorted(
        [
            {
                "id": tp.id,
                "name": tp.name,
                "category": tp.category,
                "risk_score": round(float(tp.risk_score or 0.0), 1),
                "affected_assets": len(tp_dep_assets.get(tp.id, set())),
                "missing_sri_count": tp_missing_sri.get(tp.id, 0),
            }
            for tp in tps
        ],
        key=lambda x: (-x["risk_score"], -x["affected_assets"], x["name"]),
    )[:4]

    top_attack_paths = [
        {
            "pattern": p.pattern,
            "title": p.title,
            "score": round(float(p.score or 0.0), 1),
        }
        for p in paths[:3]
    ]

    # Highest-impact Fix-First remediation recommendations
    remed_map: dict[str, dict] = defaultdict(lambda: {"action": "", "risk_removed": 0.0, "finding_count": 0, "frameworks": set()})
    for f in actionable:
        act = f.remediation_action or f.title
        remed_map[act]["action"] = act
        remed_map[act]["risk_removed"] = round(remed_map[act]["risk_removed"] + float(f.risk_score or 0.0), 1)
        remed_map[act]["finding_count"] += 1
        for tag in normalize_compliance_tags(f.compliance_tags, cfg=comp_cfg):
            remed_map[act]["frameworks"].add(tag["framework"])

    top_remediations = sorted(
        [
            {
                "action": v["action"],
                "risk_removed": v["risk_removed"],
                "risk_share_pct": round(100.0 * v["risk_removed"] / max(1.0, total_risk), 1),
                "finding_count": v["finding_count"],
                "frameworks": sorted(v["frameworks"]),
            }
            for v in remed_map.values()
        ],
        key=lambda x: (-x["risk_removed"], x["action"]),
    )[:4]

    # Important newly discovered or changed exposures for this scan
    notable_changes = [
        {
            "entity_type": c.entity_type,
            "entity_key": c.entity_key,
            "event_type": c.event_type,
            "risk_delta": round(float(c.risk_delta or 0.0), 1),
            "significance": c.significance,
            "summary": (
                f"{(c.diff or {}).get('old_version')} → {(c.diff or {}).get('new_version')} "
                f"({(c.diff or {}).get('direction', 'changed')})"
                if c.entity_type == "technology" and c.event_type == "CHANGED"
                else f"{c.event_type} {c.entity_type}: {c.entity_key}"
            ),
        }
        for c in changes[:5]
    ]

    # Regulatory theme summary
    reg_summary = summarize_regulatory_themes(actionable, cfg=comp_cfg)

    # Evidence & confidence statistics
    avg_conf = round(
        sum(float(f.confidence or 0.0) for f in actionable) / max(1, len(actionable)),
        3,
    ) if actionable else 0.0
    ev_count = db.query(Evidence).filter(Evidence.scan_id <= scan.id).count()
    audit_status = verify_audit_chain(db)

    risk_delta = float((scan.stats or {}).get("risk_delta_since_prev", 0.0))
    shadow_count = sum(1 for a in assets if a.is_shadow)
    nonprod_count = sum(1 for a in assets if a.env not in ("Production", "Unknown"))
    undoc_api_count = sum(1 for x in apis if not x.documented)

    default_narrative = (
        f"Scan #{scan.id} ({scan.mode}) observed {len(assets)} external asset(s) across {org_name} "
        f"with an aggregate risk score of {total_risk} ({severity_counts['Critical']} Critical, "
        f"{severity_counts['High']} High actionable findings; {len(suppressed)} noisy/backported findings suppressed). "
        f"Key exposures include {shadow_count} shadow asset(s), {nonprod_count} exposed non-production asset(s), "
        f"{undoc_api_count} undocumented API(s), and {len(tps)} external third-party dependency provider(s)."
    )
    if top_remediations:
        top_pct = round(sum(r["risk_share_pct"] for r in top_remediations[:3]), 1)
        default_narrative += f" Executing the top {min(3, len(top_remediations))} Fix-First actions removes {min(100.0, top_pct)}% of measured external risk."

    narrative = default_narrative
    llm_used = False
    # Optional cached LLM enhancement ONLY when explicitly requested AND configured locally
    if include_llm and cfg.llm_provider == "openai_compat" and cfg.scope_file.exists() and cfg.scope_secret:
        try:
            guard = ScopeGuard(cfg.scope_file, cfg.scope_secret, db)
            gw = LlmGateway(db, cfg, guard)
            resp, used = gw.llm_json(
                system="Write a concise, factual 3-sentence executive cyber-risk summary for a bank board using only the supplied aggregate metrics. Return JSON {narrative}.",
                user=default_narrative,
                fallback={"narrative": default_narrative},
            )
            narrative = str(resp.get("narrative") or default_narrative)
            llm_used = bool(used)
        except Exception:
            narrative = default_narrative
            llm_used = False

    is_synthetic = scan.mode in ("lab", "fixture")
    synthetic_disclosure = (
        f"Synthetic Data Disclosure: Scan #{scan.id} ran in '{scan.mode}' mode against the isolated "
        f"demo-bank lab (demobank.test). Attribution ML models are trained on synthetic lab candidates "
        f"and decoys to demonstrate methodology, not real-world banking estate accuracy."
        if is_synthetic
        else "Methodology Disclosure: Attribution ML models were calibrated on synthetic lab baselines; verify findings against internal CMDB records."
    )

    return {
        "empty": False,
        "title": f"{org_name} — External Attack Surface & Supply Chain Board Brief",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "llm_used": llm_used,
        "scan": {
            "id": scan.id,
            "mode": scan.mode,
            "status": scan.status,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "is_historical": is_historical,
            "historical_observations_available": bool(assets or findings or apis),
            "third_party_snapshot_available": data["third_party_historical"],
        },
        "executive_summary": narrative,
        "risk_summary": {
            "total_risk": total_risk,
            "risk_delta": risk_delta,
            "severity_counts": severity_counts,
            "actionable_findings": len(actionable),
            "suppressed_findings": len(suppressed),
            "assets": len(assets),
            "shadow_assets": shadow_count,
            "nonprod_exposed": nonprod_count,
            "apis": len(apis),
            "undocumented_apis": undoc_api_count,
            "third_parties": len(tps),
            "cve_funnel": (scan.stats or {}).get("cve_funnel", {}),
        },
        "notable_changes": notable_changes,
        "third_party_risks": {
            "top_vendors": top_third_parties,
            "top_attack_paths": top_attack_paths,
        },
        "affected_journeys": affected_journeys,
        "top_remediations": top_remediations,
        "regulatory_summary": reg_summary,
        "evidence_and_confidence_caveat": {
            "average_finding_confidence": avg_conf,
            "evidence_records_up_to_scan": ev_count,
            "audit_chain_valid": bool(audit_status.get("valid", False)),
            "audit_entries": int(audit_status.get("entries", 0)),
            "note": (
                "Every actionable finding is backed by raw passive/lab observation evidence and a "
                "calibrated confidence score. External attack-surface observations do not replace "
                "authenticated internal vulnerability or penetration testing."
            ),
        },
        "regulatory_disclaimer": comp_cfg.get("disclaimer", REGULATORY_DISCLAIMER),
        "synthetic_data_disclosure": synthetic_disclosure,
    }
