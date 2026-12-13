from datetime import datetime, timezone
from drishti.core.confidence import add_evidence
from drishti.core.models import (
    Asset, ChangeEvent, EntityObservation, Evidence, Finding, Scan,
)
from drishti.engines.tech_cve import classify_version_change
from drishti.stages.context import ScanContext

MIN_TECH_CHANGE_CONFIDENCE = 0.50


def _record_change_once(
    ctx: ScanContext,
    *,
    entity_type: str,
    entity_key: str,
    event_type: str,
    diff: dict,
    risk_delta: float,
    significance: str,
) -> bool:
    """Inserts a ChangeEvent only if an identical event for this scan does not already exist."""
    existing = (
        ctx.db.query(ChangeEvent)
        .filter_by(
            scan_id=ctx.scan_id,
            entity_type=entity_type,
            entity_key=entity_key,
            event_type=event_type,
        )
        .first()
    )
    if existing is not None:
        return False
    ctx.db.add(ChangeEvent(
        scan_id=ctx.scan_id,
        entity_type=entity_type,
        entity_key=entity_key,
        event_type=event_type,
        diff=diff,
        risk_delta=risk_delta,
        significance=significance,
    ))
    return True


def _obs_map(db, scan_id: int, entity_type: str) -> dict[int, dict]:
    rows = (
        db.query(EntityObservation)
        .filter_by(scan_id=scan_id, entity_type=entity_type)
        .all()
    )
    return {r.entity_id: dict(r.snapshot or {}) for r in rows}


def _actionable_vuln_ids_for_tech(finding_obs: dict[int, dict], asset_id: int, tech_id: int) -> tuple[set[str], float]:
    ids: set[str] = set()
    risk_sum = 0.0
    for snap in finding_obs.values():
        if snap.get("asset_id") != asset_id or snap.get("tech_id") != tech_id:
            continue
        if snap.get("verdict") not in ("Applicable", "Likely"):
            continue
        cid = snap.get("cve_id") or (snap.get("signals") or {}).get("osv_id")
        if cid:
            ids.add(str(cid))
        risk_sum += float(snap.get("risk_score") or 0.0)
    return ids, round(risk_sum, 1)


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

    observed_at = datetime.now(timezone.utc).isoformat()

    # Load immutable observations for prev_scan and current scan
    prev_assets = _obs_map(ctx.db, prev_scan.id, "asset")
    cur_assets = _obs_map(ctx.db, ctx.scan_id, "asset")
    prev_techs = _obs_map(ctx.db, prev_scan.id, "technology")
    cur_techs = _obs_map(ctx.db, ctx.scan_id, "technology")
    prev_findings = _obs_map(ctx.db, prev_scan.id, "finding")
    cur_findings = _obs_map(ctx.db, ctx.scan_id, "finding")

    # Fallback to ORM Asset rows if unit test invokes s08_diff without pre-persisted asset observations
    if not cur_assets:
        for a in ctx.db.query(Asset).filter(Asset.status == "active").all():
            cur_assets[a.id] = {"fqdn": a.fqdn, "env": a.env, "ip": a.ip, "is_shadow": a.is_shadow, "first_seen_scan": a.first_seen_scan}

    # 1. Newly discovered or reappeared assets (comparing immutable observations across consecutive scans)
    prev_asset_fqdns = {str(s.get("fqdn") or "").lower() for s in prev_assets.values() if s.get("fqdn")}
    for aid, snap in cur_assets.items():
        fqdn = str(snap.get("fqdn") or "")
        if not fqdn:
            continue
        is_first_ever = snap.get("first_seen_scan") == ctx.scan_id
        is_reappeared = bool(prev_asset_fqdns) and fqdn.lower() not in prev_asset_fqdns and not is_first_ever
        if not (is_first_ever or is_reappeared):
            continue
        a_risk = round(
            sum(
                float(f.get("risk_score") or 0.0)
                for f in cur_findings.values()
                if f.get("asset_id") == aid and f.get("verdict") in ("Applicable", "Likely")
            ),
            1,
        )
        env = snap.get("env", "Unknown")
        is_shadow = bool(snap.get("is_shadow", False))
        sig = "Critical" if (is_shadow or env != "Production" or a_risk >= 50) else "Medium"
        ev_type = "NEW" if is_first_ever else "REAPPEARED"
        if _record_change_once(
            ctx,
            entity_type="asset",
            entity_key=fqdn,
            event_type=ev_type,
            diff={"env": env, "ip": snap.get("ip"), "is_shadow": is_shadow, "observed_at": observed_at},
            risk_delta=a_risk,
            significance=sig,
        ):
            events.append({"entity": fqdn, "event": ev_type, "risk_delta": a_risk})

    # 2. Disappeared assets
    for a in ctx.db.query(Asset).filter(Asset.status == "gone", Asset.last_seen_scan == prev_scan.id).all():
        if _record_change_once(
            ctx,
            entity_type="asset",
            entity_key=a.fqdn,
            event_type="REMOVED",
            diff={"previous_env": a.env, "observed_at": observed_at},
            risk_delta=0.0,
            significance="Low",
        ):
            events.append({"entity": a.fqdn, "event": "REMOVED", "risk_delta": 0.0})

    # 3. Technology version changes between consecutive scans (FR-3.5 — immutable EntityObservation comparison)
    prev_tech_by_key: dict[tuple[int, str], tuple[int, dict]] = {}
    for tid, snap in prev_techs.items():
        key = (int(snap.get("asset_id") or 0), str(snap.get("product") or "").lower())
        prev_tech_by_key[key] = (tid, snap)

    for tid, cur_snap in cur_techs.items():
        asset_id = int(cur_snap.get("asset_id") or 0)
        product = str(cur_snap.get("product") or "")
        key = (asset_id, product.lower())
        if key not in prev_tech_by_key:
            continue

        prev_tid, prev_snap = prev_tech_by_key[key]
        old_conf = float(prev_snap.get("confidence") or 0.0)
        new_conf = float(cur_snap.get("confidence") or 0.0)
        # Do not emit events for missing or low-confidence values without sufficient evidence
        if old_conf < MIN_TECH_CHANGE_CONFIDENCE or new_conf < MIN_TECH_CHANGE_CONFIDENCE:
            continue

        cls = classify_version_change(
            old_upstream=prev_snap.get("upstream_version"),
            new_upstream=cur_snap.get("upstream_version"),
            old_distro_rev=prev_snap.get("distro_pkg_rev"),
            new_distro_rev=cur_snap.get("distro_pkg_rev"),
            old_raw=prev_snap.get("version"),
            new_raw=cur_snap.get("version"),
        )
        if not cls["changed"]:
            continue

        fqdn = str((cur_assets.get(asset_id) or prev_assets.get(asset_id) or {}).get("fqdn") or f"asset:{asset_id}")
        prev_cves, prev_risk = _actionable_vuln_ids_for_tech(prev_findings, asset_id, prev_tid)
        cur_cves, cur_risk = _actionable_vuln_ids_for_tech(cur_findings, asset_id, tid)
        cves_added = sorted(cur_cves - prev_cves)
        cves_removed = sorted(prev_cves - cur_cves)
        tech_risk_delta = round(cur_risk - prev_risk, 1)

        direction = cls["direction"]
        if cves_added or direction in ("downgrade", "distro_patch_downgrade") or tech_risk_delta >= 25.0:
            sig = "Critical"
        elif direction in ("upgrade", "distro_patch_upgrade") and (cves_removed or abs(tech_risk_delta) >= 10.0):
            sig = "High"
        else:
            sig = "Medium"

        diff_payload = {
            "asset": fqdn,
            "asset_id": asset_id,
            "tech_id": tid,
            "product": product,
            "old_version": prev_snap.get("version") or prev_snap.get("upstream_version"),
            "new_version": cur_snap.get("version") or cur_snap.get("upstream_version"),
            "old_upstream_version": prev_snap.get("upstream_version"),
            "new_upstream_version": cur_snap.get("upstream_version"),
            "old_distro_pkg_rev": prev_snap.get("distro_pkg_rev"),
            "new_distro_pkg_rev": cur_snap.get("distro_pkg_rev"),
            "direction": direction,
            "old_confidence": round(old_conf, 3),
            "new_confidence": round(new_conf, 3),
            "prev_scan_id": prev_scan.id,
            "scan_id": ctx.scan_id,
            "cves_added": cves_added,
            "cves_removed": cves_removed,
            "observed_at": observed_at,
        }
        entity_key = f"{fqdn}:{product}"
        if _record_change_once(
            ctx,
            entity_type="technology",
            entity_key=entity_key,
            event_type="CHANGED",
            diff=diff_payload,
            risk_delta=tech_risk_delta,
            significance=sig,
        ):
            ev_exists = (
                ctx.db.query(Evidence)
                .filter_by(
                    scan_id=ctx.scan_id,
                    subject_type="tech",
                    subject_id=tid,
                    source="diff_engine",
                    method="version_change",
                )
                .first()
            )
            if ev_exists is None:
                add_evidence(
                    ctx.db,
                    ctx.scan_id,
                    "tech",
                    tid,
                    "diff_engine",
                    "version_change",
                    diff_payload,
                    round(min(old_conf, new_conf), 3),
                )
            events.append({"entity": entity_key, "event": "CHANGED", "direction": direction, "risk_delta": tech_risk_delta})

    # 4. Newly introduced actionable findings
    for f in ctx.db.query(Finding).filter(Finding.first_seen_scan == ctx.scan_id, Finding.verdict.in_(["Applicable", "Likely"])).all():
        if _record_change_once(
            ctx,
            entity_type="finding",
            entity_key=f.title,
            event_type="NEW",
            diff={"kind": f.kind, "severity": f.severity, "observed_at": observed_at},
            risk_delta=f.risk_score,
            significance=f.severity,
        ):
            events.append({"entity": f.title, "event": "NEW", "risk_delta": f.risk_score})

    prev_total = float((prev_scan.stats or {}).get("total_risk", 0.0))
    cur_total = float(ctx.stats.get("total_risk", 0.0))
    ctx.stats["risk_delta_since_prev"] = round(cur_total - prev_total, 1)
    ctx.stats["changes_detected"] = ctx.db.query(ChangeEvent).filter(ChangeEvent.scan_id == ctx.scan_id).count()
    ctx.db.commit()
    return events
