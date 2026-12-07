from drishti.core.models import Asset, ChangeEvent, Finding, Scan
from drishti.stages.context import ScanContext


def run(ctx: ScanContext) -> list[dict]:
    prev_scan = (
        ctx.db.query(Scan)
        .filter(Scan.id < ctx.scan_id, Scan.status == "completed")
        .order_by(Scan.id.desc())
        .first()
    )
    events: list[dict] = []
    if prev_scan is None:
        return events

    # 1. Newly discovered assets
    for a in ctx.db.query(Asset).filter(Asset.first_seen_scan == ctx.scan_id).all():
        a_risk = round(
            sum(f.risk_score for f in ctx.db.query(Finding).filter(Finding.asset_id == a.id, Finding.verdict.in_(["Applicable", "Likely"])).all()),
            1,
        )
        sig = "Critical" if (a.is_shadow or a.env != "Production" or a_risk >= 50) else "Medium"
        ev = ChangeEvent(
            scan_id=ctx.scan_id, entity_type="asset", entity_key=a.fqdn,
            event_type="NEW",
            diff={"env": a.env, "ip": a.ip, "is_shadow": a.is_shadow},
            risk_delta=a_risk, significance=sig,
        )
        ctx.db.add(ev)
        events.append({"entity": a.fqdn, "event": "NEW", "risk_delta": a_risk})

    # 2. Disappeared assets
    for a in ctx.db.query(Asset).filter(Asset.status == "gone", Asset.last_seen_scan == prev_scan.id).all():
        ev = ChangeEvent(
            scan_id=ctx.scan_id, entity_type="asset", entity_key=a.fqdn,
            event_type="REMOVED", diff={"previous_env": a.env}, risk_delta=0.0, significance="Low",
        )
        ctx.db.add(ev)
        events.append({"entity": a.fqdn, "event": "REMOVED", "risk_delta": 0.0})

    # 3. Newly introduced actionable findings
    for f in ctx.db.query(Finding).filter(Finding.first_seen_scan == ctx.scan_id, Finding.verdict.in_(["Applicable", "Likely"])).all():
        ev = ChangeEvent(
            scan_id=ctx.scan_id, entity_type="finding", entity_key=f.title,
            event_type="NEW", diff={"kind": f.kind, "severity": f.severity},
            risk_delta=f.risk_score, significance=f.severity,
        )
        ctx.db.add(ev)
        events.append({"entity": f.title, "event": "NEW", "risk_delta": f.risk_score})

    prev_total = float((prev_scan.stats or {}).get("total_risk", 0.0))
    cur_total = float(ctx.stats.get("total_risk", 0.0))
    ctx.stats["risk_delta_since_prev"] = round(cur_total - prev_total, 1)
    ctx.stats["changes_detected"] = len(events)
    ctx.db.commit()
    return events
