from pathlib import Path
import yaml
from sqlalchemy.orm import Session
from drishti.core.models import ApiEndpoint, Asset, ChangeEvent, Dependency, Finding, Scan, Technology, ThirdParty


def run_benchmark(db: Session, lab_dir: Path) -> dict:
    gt = yaml.safe_load((lab_dir / "ground_truth.yaml").read_text(encoding="utf-8"))
    latest_scan = db.query(Scan).filter(Scan.status == "completed").order_by(Scan.id.desc()).first()
    if not latest_scan:
        return {"error": "No completed scan found. Run a scan first."}

    assets = db.query(Asset).filter(Asset.status == "active").all()
    asset_by_fqdn = {a.fqdn: a for a in assets}
    asset_by_id = {a.id: a for a in assets}

    # M1: Discovery recall
    planted_fqdns = {a["fqdn"] for a in gt["assets"]}
    found_fqdns = set(asset_by_fqdn.keys())
    m1 = len(planted_fqdns & found_fqdns) / max(1, len(planted_fqdns))

    # M2 & M11: Attribution F1 & ECE from cross-validated model stats
    attr_cv = (latest_scan.stats or {}).get("attribution_cv", {})
    m2 = float(attr_cv.get("f1", 0.0))
    m11 = float(attr_cv.get("ece", 0.0))

    # M3: Shadow-asset recall
    planted_shadows = {a["fqdn"] for a in gt["assets"] if a.get("shadow")}
    found_shadows = {a.fqdn for a in assets if a.is_shadow}
    m3 = len(planted_shadows & found_shadows) / max(1, len(planted_shadows))

    # M4: Environment macro-F1
    env_classes = sorted({a["env"] for a in gt["assets"]})
    f1s = []
    for cls in env_classes:
        tp = sum(1 for g in gt["assets"] if g["env"] == cls and asset_by_fqdn.get(g["fqdn"]) and asset_by_fqdn[g["fqdn"]].env == cls)
        fp = sum(1 for g in gt["assets"] if g["env"] != cls and asset_by_fqdn.get(g["fqdn"]) and asset_by_fqdn[g["fqdn"]].env == cls)
        fn = sum(1 for g in gt["assets"] if g["env"] == cls and (not asset_by_fqdn.get(g["fqdn"]) or asset_by_fqdn[g["fqdn"]].env != cls))
        p = tp / max(1, tp + fp)
        r = tp / max(1, tp + fn)
        f1s.append(2 * p * r / max(1e-9, p + r))
    m4 = sum(f1s) / max(1, len(f1s))

    # M5 & M6: API recall & undocumented API recall
    apis = db.query(ApiEndpoint).filter(ApiEndpoint.status == "active").all()
    api_urls = [(asset_by_id[x.asset_id].fqdn, x.api_type, x.base_url, x.documented) for x in apis if x.asset_id in asset_by_id]
    api_hits = sum(
        1 for g in gt["apis"]
        if any(fq == g["asset"] and t.lower() == g["type"].lower() and g["path"] in u for fq, t, u, _ in api_urls)
    )
    m5 = api_hits / max(1, len(gt["apis"]))

    undoc_gt = [g for g in gt["apis"] if not g["documented"]]
    undoc_hits = sum(
        1 for g in undoc_gt
        if any(fq == g["asset"] and g["path"] in u and not doc for fq, _, u, doc in api_urls)
    )
    m6 = undoc_hits / max(1, len(undoc_gt))

    # M7: Product and version accuracy are separate PRD measures.
    techs = db.query(Technology).filter(Technology.status == "active").all()
    product_hits = sum(
        1 for g in gt["technologies"]
        if any(asset_by_id.get(t.asset_id) and asset_by_id[t.asset_id].fqdn == g["asset"]
               and t.product == g["product"] for t in techs)
    )
    version_hits = sum(
        1 for g in gt["technologies"]
        if any(asset_by_id.get(t.asset_id) and asset_by_id[t.asset_id].fqdn == g["asset"]
               and t.product == g["product"]
               and (t.upstream_version or "").startswith(g["version"]) for t in techs)
    )
    m7_product = product_hits / max(1, len(gt["technologies"]))
    m7_version = version_hits / max(1, len(gt["technologies"]))

    # M8 & M9: CVE false-positive reduction & true-issue recall
    cve_findings = db.query(Finding).filter(Finding.kind == "cve", Finding.status == "active").all()
    f_map = {(asset_by_id[f.asset_id].fqdn, f.cve_id): f for f in cve_findings if f.asset_id in asset_by_id}

    non_app_gt = [g for g in gt["cve_labels"] if not g["applicable"]]
    app_gt = [g for g in gt["cve_labels"] if g["applicable"]]

    fp_suppressed = sum(
        1 for g in non_app_gt
        if (g["asset"], g["cve"]) not in f_map or f_map[(g["asset"], g["cve"])].verdict in ("Not applicable", "Unlikely")
    )
    tp_retained = sum(
        1 for g in app_gt
        if (g["asset"], g["cve"]) in f_map and f_map[(g["asset"], g["cve"])].verdict in ("Applicable", "Likely")
    )
    m8 = fp_suppressed / max(1, len(non_app_gt))
    m9 = tp_retained / max(1, len(app_gt))

    # M10: Third-party recall
    deps = db.query(Dependency).filter(Dependency.status == "active").all()
    tp_map = {t.id: t.name for t in db.query(ThirdParty).all()}
    dep_tuples = {(asset_by_id[d.asset_id].fqdn, tp_map.get(d.third_party_id, ""), d.kind) for d in deps if d.asset_id in asset_by_id}
    tp_hits = sum(1 for g in gt["third_parties"] if (g["asset"], g["vendor"], g["kind"]) in dep_tuples)
    m10 = tp_hits / max(1, len(gt["third_parties"]))

    funnel = (latest_scan.stats or {}).get("cve_funnel", {})

    # M12: every asset first seen in this scan must appear in its change feed.
    new_assets = db.query(Asset).filter(Asset.first_seen_scan == latest_scan.id).all()
    new_asset_keys = {a.fqdn for a in new_assets}
    new_asset_events = {
        e.entity_key for e in db.query(ChangeEvent)
        .filter_by(scan_id=latest_scan.id, entity_type="asset", event_type="NEW").all()
    }
    m12 = (len(new_asset_keys & new_asset_events) / max(1, len(new_asset_keys))) if new_asset_keys else 1.0
    previous_completed = db.query(Scan).filter(
        Scan.id < latest_scan.id, Scan.status == "completed"
    ).first()
    m12_applicable = previous_completed is not None
    # M13: recorded end-to-end scan duration; compare against PRD's 10-minute ceiling.
    duration_sec = float((latest_scan.stats or {}).get("duration_sec", 0.0))
    m13 = latest_scan.mode == "lab" and duration_sec <= 600.0
    return {
        "scan_id": latest_scan.id,
        "mode": latest_scan.mode,
        "synthetic_disclosure": "Drishti Bench evaluates pipeline accuracy against the controlled demobank.test lab ground_truth.yaml and synthetic decoys.",
        "metrics": [
            {"id": "M1", "name": "Discovery Recall", "value": round(m1, 4), "target": ">= 0.95", "passed": m1 >= 0.95},
            {"id": "M2", "name": "Attribution F1 (CV)", "value": round(m2, 4), "target": ">= 0.90", "passed": m2 >= 0.90},
            {"id": "M3", "name": "Shadow Asset Recall", "value": round(m3, 4), "target": ">= 0.80", "passed": m3 >= 0.80},
            {"id": "M4", "name": "Environment Macro-F1", "value": round(m4, 4), "target": ">= 0.90", "passed": m4 >= 0.90},
            {"id": "M5", "name": "API Discovery Recall", "value": round(m5, 4), "target": ">= 0.90", "passed": m5 >= 0.90},
            {"id": "M6", "name": "Undocumented API Recall", "value": round(m6, 4), "target": ">= 0.80", "passed": m6 >= 0.80},
            {"id": "M7", "name": "Technology Product Accuracy", "value": round(m7_product, 4), "target": ">= 0.90", "passed": m7_product >= 0.90},
            {"id": "M7b", "name": "Technology Version Accuracy", "value": round(m7_version, 4), "target": ">= 0.80", "passed": m7_version >= 0.80},
            {"id": "M8", "name": "CVE False-Positive Reduction", "value": round(m8, 4), "target": ">= 0.60", "passed": m8 >= 0.60},
            {"id": "M9", "name": "True CVE Recall Preserved", "value": round(m9, 4), "target": ">= 0.95", "passed": m9 >= 0.95},
            {"id": "M10", "name": "Third-Party Recall", "value": round(m10, 4), "target": ">= 0.90", "passed": m10 >= 0.90},
            {"id": "M11", "name": "Attribution Calibration Error (ECE; CVE calibration not yet measured)", "value": round(m11, 4), "target": "<= 0.10", "passed": m11 <= 0.10, "coverage": "attribution only"},
            {"id": "M12", "name": "New Asset Change-Feed Coverage", "value": round(m12, 4), "target": "100% within the same scan cycle", "passed": m12_applicable and m12 >= 1.0, "applicable": m12_applicable},
            {"id": "M13", "name": "Full Lab Scan Time", "value": round(duration_sec, 2), "unit": "seconds", "target": "<= 600 seconds", "passed": m13, "applicable": latest_scan.mode == "lab"},
        ],
        "cve_funnel": funnel,
        "reliability_bins": attr_cv.get("reliability_bins", []),
        "duration_sec": duration_sec,
    }
