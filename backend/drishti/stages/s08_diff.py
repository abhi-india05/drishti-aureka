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
    prev_apis = _obs_map(ctx.db, prev_scan.id, "api")
    cur_apis = _obs_map(ctx.db, ctx.scan_id, "api")
    prev_deps = _obs_map(ctx.db, prev_scan.id, "dependency")
    cur_deps = _obs_map(ctx.db, ctx.scan_id, "dependency")
    prev_tps = _obs_map(ctx.db, prev_scan.id, "third_party")
    cur_tps = _obs_map(ctx.db, ctx.scan_id, "third_party")
    prev_findings = _obs_map(ctx.db, prev_scan.id, "finding")
    cur_findings = _obs_map(ctx.db, ctx.scan_id, "finding")

    if not cur_assets:
        for a in ctx.db.query(Asset).filter(Asset.status == "active").all():
            cur_assets[a.id] = {
                "fqdn": a.fqdn, "env": a.env, "ip": a.ip, "is_shadow": a.is_shadow,
                "first_seen_scan": a.first_seen_scan, "cert_info": a.cert_info,
            }

    prev_asset_by_fqdn = {str(s.get("fqdn") or "").lower(): (aid, s) for aid, s in prev_assets.items() if s.get("fqdn")}
    cur_asset_by_fqdn = {str(s.get("fqdn") or "").lower(): (aid, s) for aid, s in cur_assets.items() if s.get("fqdn")}
    fqdn_for_id = {aid: str(s.get("fqdn") or f"asset:{aid}") for aid, s in {**prev_assets, **cur_assets}.items()}

    # 1. Asset NEW, REAPPEARED, CHANGED (env/IP) & Certificate Rotation/Expiry Changes
    for aid, snap in cur_assets.items():
        fqdn = str(snap.get("fqdn") or "")
        if not fqdn:
            continue
        fqdn_low = fqdn.lower()
        is_first_ever = snap.get("first_seen_scan") == ctx.scan_id
        is_reappeared = bool(prev_asset_by_fqdn) and fqdn_low not in prev_asset_by_fqdn and not is_first_ever

        if is_first_ever or is_reappeared:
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
        elif fqdn_low in prev_asset_by_fqdn:
            _, prev_snap = prev_asset_by_fqdn[fqdn_low]
            # Asset environment or IP shift
            attr_diff = {}
            if prev_snap.get("env") and snap.get("env") and prev_snap.get("env") != snap.get("env"):
                attr_diff["env"] = {"old": prev_snap.get("env"), "new": snap.get("env")}
            if prev_snap.get("ip") and snap.get("ip") and prev_snap.get("ip") != snap.get("ip"):
                attr_diff["ip"] = {"old": prev_snap.get("ip"), "new": snap.get("ip")}
            if attr_diff:
                if _record_change_once(
                    ctx,
                    entity_type="asset",
                    entity_key=fqdn,
                    event_type="CHANGED",
                    diff={**attr_diff, "prev_scan_id": prev_scan.id, "scan_id": ctx.scan_id, "observed_at": observed_at},
                    risk_delta=0.0,
                    significance="Medium",
                ):
                    events.append({"entity": fqdn, "event": "CHANGED", "risk_delta": 0.0})

            # Certificate changes (fingerprint rotation, self-signed change, expiry crossing <=30d)
            old_cert = prev_snap.get("cert_info") or {}
            new_cert = snap.get("cert_info") or {}
            old_fp = old_cert.get("fingerprint")
            new_fp = new_cert.get("fingerprint")
            cert_reason = None
            cert_sig = "Medium"
            if old_fp and new_fp and old_fp != new_fp:
                cert_reason = "TLS certificate fingerprint rotated"
                cert_sig = "High" if new_cert.get("self_signed") else "Medium"
            elif old_cert.get("present") and not new_cert.get("present"):
                cert_reason = "TLS certificate no longer observed"
                cert_sig = "High"
            elif (
                old_cert.get("days_remaining") is not None
                and new_cert.get("days_remaining") is not None
                and int(old_cert["days_remaining"]) > 30
                and int(new_cert["days_remaining"]) <= 30
            ):
                cert_reason = f"TLS certificate entered <=30 day expiry window ({new_cert['days_remaining']}d)"
                cert_sig = "High"

            if cert_reason:
                cert_diff = {
                    "asset": fqdn,
                    "reason": cert_reason,
                    "old_fingerprint": old_fp,
                    "new_fingerprint": new_fp,
                    "old_issuer": old_cert.get("issuer_org"),
                    "new_issuer": new_cert.get("issuer_org"),
                    "days_remaining": new_cert.get("days_remaining"),
                    "observed_at": observed_at,
                }
                if _record_change_once(
                    ctx,
                    entity_type="certificate",
                    entity_key=fqdn,
                    event_type="CHANGED",
                    diff=cert_diff,
                    risk_delta=0.0,
                    significance=cert_sig,
                ):
                    add_evidence(ctx.db, ctx.scan_id, "asset", aid, "diff_engine", "certificate_change", cert_diff, 0.95)
                    events.append({"entity": fqdn, "event": "CERT_CHANGED", "risk_delta": 0.0})

    # 2. Disappeared assets
    for fqdn_low, (_, prev_snap) in prev_asset_by_fqdn.items():
        if fqdn_low not in cur_asset_by_fqdn:
            fqdn = str(prev_snap.get("fqdn") or fqdn_low)
            if _record_change_once(
                ctx,
                entity_type="asset",
                entity_key=fqdn,
                event_type="REMOVED",
                diff={"previous_env": prev_snap.get("env"), "observed_at": observed_at},
                risk_delta=0.0,
                significance="Low",
            ):
                events.append({"entity": fqdn, "event": "REMOVED", "risk_delta": 0.0})

    # 3. Technology version changes between consecutive scans (FR-3.5)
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

        fqdn = fqdn_for_id.get(asset_id, f"asset:{asset_id}")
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
                .filter_by(scan_id=ctx.scan_id, subject_type="tech", subject_id=tid, source="diff_engine", method="version_change")
                .first()
            )
            if ev_exists is None:
                add_evidence(ctx.db, ctx.scan_id, "tech", tid, "diff_engine", "version_change", diff_payload, round(min(old_conf, new_conf), 3))
            events.append({"entity": entity_key, "event": "CHANGED", "direction": direction, "risk_delta": tech_risk_delta})

    # 4. API & Endpoint changes (NEW, REMOVED, auth/documented/endpoints CHANGED)
    prev_api_by_key = {(s.get("api_type"), s.get("base_url")): (aid, s) for aid, s in prev_apis.items()}
    cur_api_by_key = {(s.get("api_type"), s.get("base_url")): (aid, s) for aid, s in cur_apis.items()}
    for k, (api_id, cur_s) in cur_api_by_key.items():
        ekey = f"{k[0]} {k[1]}"
        if k not in prev_api_by_key:
            sig = "High" if (not cur_s.get("documented") or cur_s.get("auth_type") == "none") else "Medium"
            if _record_change_once(
                ctx,
                entity_type="api",
                entity_key=ekey,
                event_type="NEW",
                diff={"auth_type": cur_s.get("auth_type"), "documented": cur_s.get("documented"), "observed_at": observed_at},
                risk_delta=float(cur_s.get("risk_score") or 0.0),
                significance=sig,
            ):
                events.append({"entity": ekey, "event": "NEW", "risk_delta": float(cur_s.get("risk_score") or 0.0)})
        else:
            _, prev_s = prev_api_by_key[k]
            api_diff = {}
            if prev_s.get("auth_type") != cur_s.get("auth_type"):
                api_diff["auth_type"] = {"old": prev_s.get("auth_type"), "new": cur_s.get("auth_type")}
            if bool(prev_s.get("documented")) != bool(cur_s.get("documented")):
                api_diff["documented"] = {"old": bool(prev_s.get("documented")), "new": bool(cur_s.get("documented"))}
            old_eps = set(prev_s.get("endpoints") or [])
            new_eps = set(cur_s.get("endpoints") or [])
            if old_eps != new_eps:
                api_diff["endpoints_added"] = sorted(new_eps - old_eps)
                api_diff["endpoints_removed"] = sorted(old_eps - new_eps)
            if api_diff:
                delta = round(float(cur_s.get("risk_score") or 0.0) - float(prev_s.get("risk_score") or 0.0), 1)
                sig = "Critical" if cur_s.get("auth_type") == "none" and prev_s.get("auth_type") != "none" else "Medium"
                if _record_change_once(
                    ctx,
                    entity_type="api",
                    entity_key=ekey,
                    event_type="CHANGED",
                    diff={**api_diff, "observed_at": observed_at},
                    risk_delta=delta,
                    significance=sig,
                ):
                    add_evidence(ctx.db, ctx.scan_id, "api", api_id, "diff_engine", "api_change", api_diff, 0.92)
                    events.append({"entity": ekey, "event": "CHANGED", "risk_delta": delta})

    for k, (_, prev_s) in prev_api_by_key.items():
        if k not in cur_api_by_key:
            ekey = f"{k[0]} {k[1]}"
            if _record_change_once(
                ctx,
                entity_type="api",
                entity_key=ekey,
                event_type="REMOVED",
                diff={"previous_auth": prev_s.get("auth_type"), "observed_at": observed_at},
                risk_delta=round(-float(prev_s.get("risk_score") or 0.0), 1),
                significance="Low",
            ):
                events.append({"entity": ekey, "event": "REMOVED", "risk_delta": 0.0})

    # 5. Third-Party Dependency & Vendor Risk Changes
    tp_names = {tid: str(s.get("name") or f"vendor:{tid}") for tid, s in {**prev_tps, **cur_tps}.items()}
    prev_dep_by_key = {(s.get("asset_id"), s.get("third_party_id"), s.get("kind")): (did, s) for did, s in prev_deps.items()}
    cur_dep_by_key = {(s.get("asset_id"), s.get("third_party_id"), s.get("kind")): (did, s) for did, s in cur_deps.items()}

    for k, (did, cur_d) in cur_dep_by_key.items():
        ekey = f"{fqdn_for_id.get(k[0], str(k[0]))} -> {tp_names.get(k[1], str(k[1]))} [{k[2]}]"
        if k not in prev_dep_by_key:
            sig = "High" if (cur_d.get("kind") == "script" and cur_d.get("has_sri") is False) else "Medium"
            if _record_change_once(
                ctx,
                entity_type="dependency",
                entity_key=ekey,
                event_type="NEW",
                diff={"detail": cur_d.get("detail"), "has_sri": cur_d.get("has_sri"), "observed_at": observed_at},
                risk_delta=0.0,
                significance=sig,
            ):
                events.append({"entity": ekey, "event": "NEW", "risk_delta": 0.0})
        else:
            _, prev_d = prev_dep_by_key[k]
            if prev_d.get("has_sri") != cur_d.get("has_sri") or prev_d.get("detail") != cur_d.get("detail"):
                sig = "High" if (prev_d.get("has_sri") is True and cur_d.get("has_sri") is False) else "Medium"
                ddiff = {
                    "old_has_sri": prev_d.get("has_sri"),
                    "new_has_sri": cur_d.get("has_sri"),
                    "old_detail": prev_d.get("detail"),
                    "new_detail": cur_d.get("detail"),
                    "observed_at": observed_at,
                }
                if _record_change_once(
                    ctx,
                    entity_type="dependency",
                    entity_key=ekey,
                    event_type="CHANGED",
                    diff=ddiff,
                    risk_delta=0.0,
                    significance=sig,
                ):
                    add_evidence(ctx.db, ctx.scan_id, "dep", did, "diff_engine", "dependency_change", ddiff, 0.90)
                    events.append({"entity": ekey, "event": "CHANGED", "risk_delta": 0.0})

    for k, (_, prev_d) in prev_dep_by_key.items():
        if k not in cur_dep_by_key:
            ekey = f"{fqdn_for_id.get(k[0], str(k[0]))} -> {tp_names.get(k[1], str(k[1]))} [{k[2]}]"
            if _record_change_once(
                ctx,
                entity_type="dependency",
                entity_key=ekey,
                event_type="REMOVED",
                diff={"previous_detail": prev_d.get("detail"), "observed_at": observed_at},
                risk_delta=0.0,
                significance="Low",
            ):
                events.append({"entity": ekey, "event": "REMOVED", "risk_delta": 0.0})

    # Vendor risk score shifts >= 5.0 points
    for tid, cur_tp in cur_tps.items():
        if tid in prev_tps:
            old_r = float(prev_tps[tid].get("risk_score") or 0.0)
            new_r = float(cur_tp.get("risk_score") or 0.0)
            if abs(new_r - old_r) >= 5.0:
                vname = str(cur_tp.get("name") or f"vendor:{tid}")
                delta = round(new_r - old_r, 1)
                if _record_change_once(
                    ctx,
                    entity_type="third_party",
                    entity_key=vname,
                    event_type="CHANGED",
                    diff={"old_risk_score": old_r, "new_risk_score": new_r, "observed_at": observed_at},
                    risk_delta=delta,
                    significance="High" if delta > 0 else "Low",
                ):
                    events.append({"entity": vname, "event": "CHANGED", "risk_delta": delta})

    # 6. Vulnerability / Finding changes (NEW, RESOLVED, and severity/verdict CHANGED)
    prev_act_findings = {fid: s for fid, s in prev_findings.items() if s.get("verdict") in ("Applicable", "Likely")}
    cur_act_findings = {fid: s for fid, s in cur_findings.items() if s.get("verdict") in ("Applicable", "Likely")}

    for fid, cur_f in cur_act_findings.items():
        title = str(cur_f.get("title") or f"finding:{fid}")
        if fid not in prev_act_findings:
            if _record_change_once(
                ctx,
                entity_type="finding",
                entity_key=title,
                event_type="NEW",
                diff={"kind": cur_f.get("kind"), "severity": cur_f.get("severity"), "observed_at": observed_at},
                risk_delta=float(cur_f.get("risk_score") or 0.0),
                significance=str(cur_f.get("severity") or "Medium"),
            ):
                events.append({"entity": title, "event": "NEW", "risk_delta": float(cur_f.get("risk_score") or 0.0)})
        else:
            prev_f = prev_act_findings[fid]
            old_r = float(prev_f.get("risk_score") or 0.0)
            new_r = float(cur_f.get("risk_score") or 0.0)
            if prev_f.get("severity") != cur_f.get("severity") or abs(new_r - old_r) >= 5.0:
                delta = round(new_r - old_r, 1)
                if _record_change_once(
                    ctx,
                    entity_type="finding",
                    entity_key=title,
                    event_type="CHANGED",
                    diff={
                        "old_severity": prev_f.get("severity"),
                        "new_severity": cur_f.get("severity"),
                        "old_risk_score": old_r,
                        "new_risk_score": new_r,
                        "observed_at": observed_at,
                    },
                    risk_delta=delta,
                    significance="High" if delta > 0 else "Low",
                ):
                    events.append({"entity": title, "event": "CHANGED", "risk_delta": delta})

    for fid, prev_f in prev_act_findings.items():
        if fid not in cur_act_findings:
            title = str(prev_f.get("title") or f"finding:{fid}")
            old_r = float(prev_f.get("risk_score") or 0.0)
            if _record_change_once(
                ctx,
                entity_type="finding",
                entity_key=title,
                event_type="RESOLVED",
                diff={"kind": prev_f.get("kind"), "previous_severity": prev_f.get("severity"), "observed_at": observed_at},
                risk_delta=round(-old_r, 1),
                significance="Low",
            ):
                events.append({"entity": title, "event": "RESOLVED", "risk_delta": round(-old_r, 1)})

    # Also catch brand-new Finding ORM rows if unit test invokes s08_diff without cur_findings observations
    if not cur_findings:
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
    risk_delta_total = round(cur_total - prev_total, 1)
    ctx.stats["risk_delta_since_prev"] = risk_delta_total
    ctx.stats["changes_detected"] = ctx.db.query(ChangeEvent).filter(ChangeEvent.scan_id == ctx.scan_id).count()
    ctx.db.commit()
    return events
