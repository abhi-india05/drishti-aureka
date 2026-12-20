"""SBOM Ingestion, Software Composition & Supply-Chain Blast Radius Service (Phase 3)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.config import Settings
from drishti.core.models import Asset, SbomComponent, SbomDocument, ThirdParty, ThreatMatch
from drishti.engines.sbom_engine import SbomParseError, parse_sbom_payload


def serialize_sbom_doc(doc: SbomDocument, *, asset_fqdn: str = "", vendor_name: str = "") -> dict:
    return {
        "id": doc.id, "name": doc.name, "sbom_format": doc.sbom_format, "spec_version": doc.spec_version,
        "asset_id": doc.asset_id, "asset_fqdn": asset_fqdn, "third_party_id": doc.third_party_id, "vendor_name": vendor_name,
        "is_synthetic_fixture": bool(doc.is_synthetic_fixture), "transitive_graph_available": bool(doc.transitive_graph_available),
        "component_count": doc.component_count, "vulnerable_count": doc.vulnerable_count, "policy_flag_count": doc.policy_flag_count,
        "source_note": doc.source_note, "ingested_by": doc.ingested_by,
        "ingested_at": doc.ingested_at.isoformat() if doc.ingested_at else None,
    }


def serialize_sbom_component(comp: SbomComponent, *, asset_fqdn: str = "", vendor_name: str = "", doc_name: str = "") -> dict:
    return {
        "id": comp.id, "sbom_id": comp.sbom_id, "sbom_name": doc_name,
        "asset_id": comp.asset_id, "asset_fqdn": asset_fqdn, "third_party_id": comp.third_party_id, "vendor_name": vendor_name,
        "ecosystem": comp.ecosystem, "name": comp.name, "version": comp.version, "purl": comp.purl,
        "dependency_depth": comp.dependency_depth, "parent_purl": comp.parent_purl,
        "license_id": comp.license_id, "license_policy_risk": comp.license_policy_risk, "sha256": comp.sha256,
        "is_typosquat_suspect": bool(comp.is_typosquat_suspect), "typosquat_target": comp.typosquat_target,
        "vuln_ids": list(comp.vuln_ids or []), "vuln_severity": comp.vuln_severity,
        "risk_score": comp.risk_score, "evidence": comp.evidence or {},
    }


def ingest_sbom_document(db: Session, payload: dict, *, settings: Settings, asset_id: int | None = None, third_party_id: int | None = None, name_override: str | None = None, actor: str = "analyst") -> dict:
    try:
        parsed = parse_sbom_payload(payload, cache_dir=settings.cache_dir)
    except SbomParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    resolved_asset = db.get(Asset, asset_id) if asset_id is not None else None
    if resolved_asset is None and parsed.get("asset_fqdn_hint"):
        resolved_asset = db.query(Asset).filter(Asset.fqdn.ilike(parsed["asset_fqdn_hint"])).first()
    resolved_vendor = db.get(ThirdParty, third_party_id) if third_party_id is not None else None
    if resolved_vendor is None and parsed.get("vendor_name_hint"):
        resolved_vendor = db.query(ThirdParty).filter(ThirdParty.name.ilike(parsed["vendor_name_hint"])).first()

    doc_name = (name_override or parsed["name"]).strip()[:160]
    now = datetime.now(timezone.utc)
    comps = parsed["components"]
    vuln_count = sum(1 for c in comps if c["vuln_ids"])
    policy_count = sum(1 for c in comps if c["license_policy_risk"] != "none" or c["is_typosquat_suspect"])

    doc = db.query(SbomDocument).filter_by(name=doc_name).first()
    if doc is None:
        doc = SbomDocument(
            name=doc_name, sbom_format=parsed["sbom_format"], spec_version=parsed["spec_version"],
            asset_id=resolved_asset.id if resolved_asset else None, third_party_id=resolved_vendor.id if resolved_vendor else None,
            is_synthetic_fixture=bool(parsed["is_synthetic_fixture"]), transitive_graph_available=bool(parsed["transitive_graph_available"]),
            component_count=len(comps), vulnerable_count=vuln_count, policy_flag_count=policy_count,
            source_note=parsed["source_note"], ingested_by=actor, ingested_at=now,
        )
        db.add(doc)
        db.flush()
    else:
        doc.sbom_format = parsed["sbom_format"]
        doc.spec_version = parsed["spec_version"]
        doc.asset_id = resolved_asset.id if resolved_asset else doc.asset_id
        doc.third_party_id = resolved_vendor.id if resolved_vendor else doc.third_party_id
        doc.is_synthetic_fixture = bool(parsed["is_synthetic_fixture"])
        doc.transitive_graph_available = bool(parsed["transitive_graph_available"])
        doc.component_count = len(comps)
        doc.vulnerable_count = vuln_count
        doc.policy_flag_count = policy_count
        doc.source_note = parsed["source_note"]
        doc.ingested_by = actor
        doc.ingested_at = now

    # Replace the document's component set: remove components no longer present in the
    # newest revision so re-ingesting an SBOM never leaves stale dependencies behind.
    incoming_purls = {c["purl"] for c in comps}
    existing_rows = db.query(SbomComponent).filter_by(sbom_id=doc.id).all()
    existing_by_purl = {row.purl: row for row in existing_rows}
    for row in existing_rows:
        if row.purl not in incoming_purls:
            db.delete(row)
    for c in comps:
        existing_c = existing_by_purl.get(c["purl"])
        if existing_c is None:
            db.add(SbomComponent(sbom_id=doc.id, asset_id=doc.asset_id, third_party_id=doc.third_party_id, **c))
        else:
            existing_c.asset_id = doc.asset_id
            existing_c.third_party_id = doc.third_party_id
            for k, v in c.items():
                setattr(existing_c, k, v)
    db.flush()

    append_audit_event(
        db, action="sbom_ingested", target=doc_name, technique="sbom_analysis", allowed=True,
        reason=f"actor={actor}; format={doc.sbom_format}; comps={len(comps)}; vulns={vuln_count}; policy_flags={policy_count}", commit=False,
    )
    db.commit()
    db.refresh(doc)
    return serialize_sbom_doc(doc, asset_fqdn=resolved_asset.fqdn if resolved_asset else "", vendor_name=resolved_vendor.name if resolved_vendor else "")


def ingest_demo_sbom_fixture(db: Session, *, settings: Settings, actor: str = "analyst") -> dict:
    path = settings.cache_dir / "demo_sbom_cyclonedx.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Offline demo CycloneDX SBOM fixture not found.")
    return ingest_sbom_document(db, json.loads(path.read_text(encoding="utf-8")), settings=settings, actor=actor)


def list_sbom_overview(db: Session) -> dict:
    docs = db.query(SbomDocument).order_by(SbomDocument.ingested_at.desc()).all()
    comps = db.query(SbomComponent).order_by(SbomComponent.risk_score.desc(), SbomComponent.id.asc()).all()
    asset_map = {a.id: a.fqdn for a in db.query(Asset).all()}
    vendor_map = {v.id: v.name for v in db.query(ThirdParty).all()}
    doc_map = {d.id: d.name for d in docs}
    return {
        "documents": [serialize_sbom_doc(d, asset_fqdn=asset_map.get(d.asset_id, "") if d.asset_id else "", vendor_name=vendor_map.get(d.third_party_id, "") if d.third_party_id else "") for d in docs],
        "components": [serialize_sbom_component(c, asset_fqdn=asset_map.get(c.asset_id, "") if c.asset_id else "", vendor_name=vendor_map.get(c.third_party_id, "") if c.third_party_id else "", doc_name=doc_map.get(c.sbom_id, "")) for c in comps],
        "summary": {
            "total_documents": len(docs), "total_components": len(comps),
            "direct_components": sum(1 for c in comps if c.dependency_depth == "direct"),
            "transitive_components": sum(1 for c in comps if c.dependency_depth == "transitive"),
            "vulnerable_components": sum(1 for c in comps if c.vuln_ids),
            "typosquat_suspects": sum(1 for c in comps if c.is_typosquat_suspect),
            "license_policy_flags": sum(1 for c in comps if c.license_policy_risk != "none"),
            "contains_synthetic_fixtures": any(d.is_synthetic_fixture for d in docs),
        },
    }


def get_component_blast_radius(db: Session, component_id: int) -> dict:
    comp = db.get(SbomComponent, component_id)
    if comp is None:
        raise HTTPException(status_code=404, detail=f"SBOM component #{component_id} not found.")
    doc = db.get(SbomDocument, comp.sbom_id)
    asset = db.get(Asset, comp.asset_id) if comp.asset_id else None
    vendor = db.get(ThirdParty, comp.third_party_id) if comp.third_party_id else None
    downstream = db.query(SbomComponent).filter_by(sbom_id=comp.sbom_id, parent_purl=comp.purl).all()
    ti_matches = db.query(ThreatMatch).filter(ThreatMatch.status == "active", ThreatMatch.asset_id == comp.asset_id).all() if comp.asset_id else []

    recommendations: list[str] = []
    if comp.vuln_ids:
        recommendations.append(f"Upgrade {comp.name} (currently {comp.version}) to remediate {', '.join(comp.vuln_ids)}.")
    if comp.is_typosquat_suspect:
        recommendations.append(f"Audit package provenance immediately: '{comp.name}' closely resembles '{comp.typosquat_target}' (potential typosquat).")
    if comp.license_policy_risk != "none":
        recommendations.append(f"Review license '{comp.license_id}' ({comp.license_policy_risk}) with legal/open-source governance.")
    if not recommendations:
        recommendations.append(f"Monitor {comp.name}@{comp.version} for future advisories.")

    return {
        "component": serialize_sbom_component(comp, asset_fqdn=asset.fqdn if asset else "", vendor_name=vendor.name if vendor else "", doc_name=doc.name if doc else ""),
        "dependency_chain": {"depth": comp.dependency_depth, "parent_purl": comp.parent_purl, "downstream_dependents": [d.purl for d in downstream], "transitive_graph_available": bool(doc.transitive_graph_available) if doc else False},
        "affected_asset": {"id": asset.id, "fqdn": asset.fqdn, "env": asset.env, "criticality": asset.criticality, "journeys": asset.journeys or []} if asset else None,
        "associated_vendor": {"id": vendor.id, "name": vendor.name, "category": vendor.category, "risk_score": vendor.risk_score} if vendor else None,
        "related_threat_match_count": len(ti_matches),
        "business_impact_summary": f"Package {comp.name}@{comp.version} ({comp.dependency_depth}) affects {asset.fqdn if asset else 'unlinked application'}" + (f" supporting {', '.join(asset.journeys)}" if (asset and asset.journeys) else "") + (f" via vendor {vendor.name}" if vendor else "") + ".",
        "recommendations": recommendations,
    }
