import time
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from drishti.core.config import Settings, get_settings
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
from drishti.stages.context import ScanContext


def _persist_scan_observations(db: Session, scan_id: int) -> None:
    """Persists immutable per-scan presence and state snapshots idempotently."""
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

    # Also snapshot ThirdParty vendors active in this scan's dependencies for full historical time travel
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
    db.commit()


def run_full_scan(
    db: Session,
    mode: str = "lab",
    settings: Settings | None = None,
    fixture_extra_forgotten: bool = False,
) -> Scan:
    cfg = settings or get_settings()
    t0 = time.perf_counter()

    guard = ScopeGuard(cfg.scope_file, cfg.scope_secret, db)
    llm = LlmGateway(db, cfg, guard)

    scan = Scan(mode=mode, status="running", stats={})
    db.add(scan)
    db.commit()
    db.refresh(scan)

    ctx = ScanContext(
        scan_id=scan.id,
        mode=mode,
        db=db,
        guard=guard,
        settings=cfg,
        llm=llm,
        fixture_extra_forgotten=fixture_extra_forgotten,
    )

    try:
        ctx.stats["assets_discovered"] = s01_discover.run(ctx)
        s02_attribute_env.run(ctx)
        ctx.stats["apis_discovered"] = s03_api_inventory.run(ctx)
        s04_tech_cve.run(ctx)
        ctx.stats["dependencies_discovered"] = s05_third_party.run(ctx)
        s06_risk_paths.run(ctx)

        # Persist immutable per-scan observations BEFORE diffing so s08_diff compares
        # immutable EntityObservation records across consecutive completed scans.
        _persist_scan_observations(db, scan.id)
        s08_diff.run(ctx)

        ctx.stats["duration_sec"] = round(time.perf_counter() - t0, 2)
        scan.status = "completed"
        scan.finished_at = datetime.now(timezone.utc)
        scan.stats = ctx.stats
        db.commit()
        db.refresh(scan)
        return scan
    except Exception as exc:
        scan.status = "failed"
        scan.stats = {"error": str(exc)}
        db.commit()
        raise
