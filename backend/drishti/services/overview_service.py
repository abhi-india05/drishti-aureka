"""Shared overview KPI & Fix-First remediation aggregation service (Phase C)."""

from __future__ import annotations

from collections import defaultdict
from sqlalchemy.orm import Session

from drishti.core.config import Settings
from drishti.core.models import Scan
from drishti.engines.compliance import (
    REGULATORY_DISCLAIMER,
    load_compliance_config,
    normalize_compliance_tags,
    summarize_regulatory_themes,
)
from drishti.services.temporal import load_scan_entities, validate_completed_scan


def build_fix_first_groups(
    actionable_findings: list,
    total_risk: float,
    comp_cfg: dict,
    *,
    limit: int = 6,
) -> list[dict]:
    """Groups actionable findings by closing remediation action, ranked by total risk removed.

    Shared by both GET /overview and GET /board-brief so numbers never drift.
    """
    remed_map: dict[str, dict] = defaultdict(
        lambda: {
            "action": "",
            "risk_removed": 0.0,
            "finding_count": 0,
            "compliance": set(),
            "frameworks": set(),
        }
    )
    for f in actionable_findings:
        act = f.remediation_action or f.title
        remed_map[act]["action"] = act
        remed_map[act]["risk_removed"] = round(remed_map[act]["risk_removed"] + float(f.risk_score or 0.0), 1)
        remed_map[act]["finding_count"] += 1
        for tag in normalize_compliance_tags(f.compliance_tags, cfg=comp_cfg):
            remed_map[act]["compliance"].add(f"{tag['document']} — {tag['theme']}")
            remed_map[act]["frameworks"].add(tag["framework"])

    grouped = sorted(
        [
            {
                "action": v["action"],
                "risk_removed": v["risk_removed"],
                "risk_share_pct": round(100.0 * v["risk_removed"] / max(1.0, total_risk), 1),
                "finding_count": v["finding_count"],
                "compliance": sorted(v["compliance"]),
                "frameworks": sorted(v["frameworks"]),
            }
            for v in remed_map.values()
        ],
        key=lambda x: (-x["risk_removed"], x["action"]),
    )
    return grouped[:limit]


def build_overview_payload(
    db: Session,
    *,
    requested_sid: int | None,
    settings: Settings,
) -> dict:
    completed_scans = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).all()
    if not completed_scans:
        if requested_sid is not None:
            validate_completed_scan(db, requested_sid)
        return {"empty": True, "message": "No scans executed yet. Click 'Run Scan' to begin."}

    target_scan = validate_completed_scan(db, requested_sid) if requested_sid is not None else completed_scans[0]
    assert target_scan is not None
    sid = target_scan.id
    is_historical = sid != completed_scans[0].id

    data = load_scan_entities(db, sid)
    assets = data["assets"]
    findings = data["findings"]
    apis = data["apis"]
    tps = data["third_parties"]
    changes = data["changes"]

    comp_cfg = load_compliance_config(settings.cache_dir)
    actionable = [f for f in findings if f.verdict in ("Applicable", "Likely")]
    total_risk = round(sum(float(f.risk_score or 0.0) for f in actionable), 1)

    fix_first = [
        {
            "action": g["action"],
            "risk_removed": g["risk_removed"],
            "risk_share_pct": g["risk_share_pct"],
            "finding_count": g["finding_count"],
            "compliance": g["compliance"],
        }
        for g in build_fix_first_groups(actionable, total_risk, comp_cfg, limit=6)
    ]

    asset_map = {a.id: a.fqdn for a in assets}
    top_risks = sorted(actionable, key=lambda f: (-float(f.risk_score or 0.0), f.id))[:6]
    reg_summary = summarize_regulatory_themes(actionable, cfg=comp_cfg)

    return {
        "scan_id": sid,
        "mode": target_scan.mode,
        "status": target_scan.status,
        "started_at": target_scan.started_at.isoformat() if target_scan.started_at else None,
        "finished_at": target_scan.finished_at.isoformat() if target_scan.finished_at else None,
        "is_historical": is_historical,
        "historical_data_available": data["has_observations"],
        "third_party_snapshot_available": data["third_party_historical"],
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
        "regulatory_summary": reg_summary,
        "regulatory_disclaimer": comp_cfg.get("disclaimer", REGULATORY_DISCLAIMER),
        "top_risks": [
            {
                "id": f.id, "title": f.title, "asset": asset_map.get(f.asset_id, ""),
                "kind": f.kind, "severity": f.severity, "risk_score": f.risk_score,
                "confidence": f.confidence,
                "compliance_tags": normalize_compliance_tags(f.compliance_tags, cfg=comp_cfg),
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
