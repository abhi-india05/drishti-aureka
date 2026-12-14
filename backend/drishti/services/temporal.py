"""Historical scan parameter validation and immutable EntityObservation snapshot queries."""

from fastapi import HTTPException
from sqlalchemy.orm import Session

from drishti.core.models import (
    ApiEndpoint,
    Asset,
    AttackPath,
    ChangeEvent,
    Dependency,
    EntityObservation,
    Finding,
    Scan,
    Technology,
    ThirdParty,
)


def resolve_scan_param(scan_id: int | None, scan: int | None) -> int | None:
    """Supports both ?scan_id=K (existing convention) and ?scan=K (TRD convention)."""
    if scan_id is not None and scan is not None and scan_id != scan:
        raise HTTPException(
            status_code=422,
            detail=f"Conflicting scan parameters: scan_id={scan_id} vs scan={scan}.",
        )
    chosen = scan_id if scan_id is not None else scan
    if chosen is not None and chosen <= 0:
        raise HTTPException(status_code=422, detail="Scan ID must be a positive integer.")
    return chosen


def validate_completed_scan(db: Session, requested_scan_id: int | None) -> Scan | None:
    """Validates an explicitly requested historical scan ID (must exist and be completed).
    Returns None when requested_scan_id is None (live/latest default).
    """
    if requested_scan_id is None:
        return None
    scan_row = db.get(Scan, requested_scan_id)
    if scan_row is None:
        raise HTTPException(status_code=404, detail=f"Scan #{requested_scan_id} not found.")
    if scan_row.status != "completed":
        raise HTTPException(
            status_code=400,
            detail=(
                f"Scan #{requested_scan_id} has status '{scan_row.status}'; "
                f"historical time-travel only supports completed scans."
            ),
        )
    return scan_row


def active_at_scan(query, model, scan_id: int | None):
    """Return entity objects materialised from the selected scan's immutable snapshot.
    Never falls back to mutable current state when scan_id is explicitly provided.
    """
    if scan_id is None:
        return query.filter(model.status == "active").all()
    entity_type = {
        Asset: "asset", Technology: "technology", ApiEndpoint: "api",
        Finding: "finding", Dependency: "dependency", ThirdParty: "third_party",
    }.get(model)
    if not entity_type:
        return []
    observations = (
        query.session.query(EntityObservation)
        .filter(
            EntityObservation.scan_id == scan_id,
            EntityObservation.entity_type == entity_type,
        )
        .order_by(EntityObservation.entity_id.asc())
        .all()
    )
    return [model(id=o.entity_id, **(o.snapshot or {})) for o in observations]


def third_parties_at_scan(
    db: Session,
    scan_id: int | None,
    deps: list[Dependency],
) -> tuple[list[ThirdParty], bool]:
    """Returns (third_parties, snapshot_available) strictly scoped to scan_id without leaking future vendors."""
    if scan_id is None:
        return db.query(ThirdParty).order_by(ThirdParty.risk_score.desc(), ThirdParty.id.asc()).all(), True

    snap_tps = active_at_scan(db.query(ThirdParty), ThirdParty, scan_id)
    if snap_tps:
        return sorted(snap_tps, key=lambda t: (-float(t.risk_score or 0.0), t.id)), True

    dep_tp_ids = {d.third_party_id for d in deps}
    if not dep_tp_ids:
        return [], True
    fallback_tps = (
        db.query(ThirdParty)
        .filter(ThirdParty.id.in_(dep_tp_ids))
        .order_by(ThirdParty.risk_score.desc(), ThirdParty.id.asc())
        .all()
    )
    return fallback_tps, False


def load_scan_entities(db: Session, scan_id: int) -> dict:
    """Single authoritative scan-scoped entity loader shared by Overview, Graph, and Board Brief."""
    assets = active_at_scan(db.query(Asset), Asset, scan_id)
    techs = active_at_scan(db.query(Technology), Technology, scan_id)
    apis = active_at_scan(db.query(ApiEndpoint), ApiEndpoint, scan_id)
    findings = active_at_scan(db.query(Finding), Finding, scan_id)
    deps = active_at_scan(db.query(Dependency), Dependency, scan_id)
    tps, tp_hist_avail = third_parties_at_scan(db, scan_id, deps)
    paths = db.query(AttackPath).filter(AttackPath.scan_id == scan_id).order_by(AttackPath.score.desc()).all()
    changes = db.query(ChangeEvent).filter(ChangeEvent.scan_id == scan_id).order_by(ChangeEvent.id.desc()).all()
    has_obs = db.query(EntityObservation.id).filter_by(scan_id=scan_id).first() is not None

    return {
        "assets": assets,
        "technologies": techs,
        "apis": apis,
        "findings": findings,
        "dependencies": deps,
        "third_parties": tps,
        "third_party_historical": tp_hist_avail,
        "has_observations": has_obs,
        "attack_paths": paths,
        "changes": changes,
    }


# Backward-compatible underscore aliases
_resolve_scan_param = resolve_scan_param
_validate_completed_scan = validate_completed_scan
_active_at_scan = active_at_scan
_third_parties_at_scan = third_parties_at_scan
