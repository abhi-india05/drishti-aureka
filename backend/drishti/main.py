from collections import defaultdict
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session
from drishti.bench.evaluate import run_benchmark
from drishti.core.config import get_settings
from drishti.core.db import get_db
from drishti.core.models import (
    ApiEndpoint, Asset, AttackPath, AuditLog, ChangeEvent, CveRecord,
    Dependency, EntityObservation, Evidence, Finding, Scan, Technology, ThirdParty,
)
from drishti.core.scope_guard import verify_audit_chain
from drishti.engines.graph_risk import build_attack_surface_graph, compute_vendor_blast_radius
from drishti.stages.orchestrator import run_full_scan

app = FastAPI(title="Drishti EASM & Supply Chain Intelligence API", version="1.0.0")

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
    label: str  # "confirmed" | "rejected"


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
    # Transient mapped objects preserve the existing response/graph code while
    # ensuring old scan selections do not display today's mutable ORM values.
    return [model(id=o.entity_id, **(o.snapshot or {})) for o in observations]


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

    # Fix-First Remediation Groups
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
            "analyst_label": a.analyst_label, "criticality": a.criticality, "journeys": a.journeys,
            "infra_info": a.infra_info, "ports": a.ports, "cert_info": a.cert_info,
        }
        for a in assets
    ]


@app.post("/feedback")
def submit_feedback(req: FeedbackRequest, db: Session = Depends(get_db)):
    asset = db.get(Asset, req.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    asset.analyst_label = req.label
    if req.label == "confirmed":
        asset.in_inventory = True
        asset.is_shadow = False
    db.commit()
    return {"asset_id": asset.id, "fqdn": asset.fqdn, "analyst_label": asset.analyst_label}


@app.get("/apis")
def list_apis(scan_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    apis = sorted(_active_at_scan(db.query(ApiEndpoint), ApiEndpoint, scan_id), key=lambda a: a.risk_score, reverse=True)
    asset_map = {a.id: a for a in _active_at_scan(db.query(Asset), Asset, scan_id)}
    return [
        {
            "id": x.id, "asset": asset_map[x.asset_id].fqdn if x.asset_id in asset_map else "",
            "env": asset_map[x.asset_id].env if x.asset_id in asset_map else "Unknown",
            "api_type": x.api_type, "base_url": x.base_url, "version": x.version,
            "docs_url": x.docs_url, "auth_type": x.auth_type, "documented": x.documented,
            "endpoints": x.endpoints, "risk_score": x.risk_score, "confidence": x.confidence,
        }
        for x in apis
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
    return {
        "scope_manifest": cfg.scope_file.read_text(encoding="utf-8") if cfg.scope_file.exists() else "",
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
