from pathlib import Path

from drishti.core.db import get_session_factory
from drishti.core.models import Asset, EntityObservation, Scan
from drishti.main import _active_at_scan


def test_observation_history_handles_disappearance_and_reappearance(tmp_path: Path):
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'history.db'}")
    with SessionLocal() as db:
        scans = []
        for _ in range(3):
            scan = Scan(mode="fixture", status="completed", stats={})
            db.add(scan)
            db.flush()
            scans.append(scan.id)

        asset = Asset(
            fqdn="uat.demobank.test", env="UAT", first_seen_scan=scans[0],
            last_seen_scan=scans[0], status="active",
        )
        db.add(asset)
        db.flush()
        db.add(EntityObservation(
            scan_id=scans[0], entity_type="asset", entity_id=asset.id,
            snapshot={"fqdn": asset.fqdn, "env": "UAT", "status": "active",
                      "first_seen_scan": scans[0], "last_seen_scan": scans[0]},
        ))
        # Scan 2 deliberately has no observation: the asset was absent.
        asset.env = "Development"
        asset.last_seen_scan = scans[2]
        db.add(EntityObservation(
            scan_id=scans[2], entity_type="asset", entity_id=asset.id,
            snapshot={"fqdn": asset.fqdn, "env": "Development", "status": "active",
                      "first_seen_scan": scans[0], "last_seen_scan": scans[2]},
        ))
        db.commit()

        scan1_assets = _active_at_scan(db.query(Asset), Asset, scans[0])
        scan2_assets = _active_at_scan(db.query(Asset), Asset, scans[1])
        scan3_assets = _active_at_scan(db.query(Asset), Asset, scans[2])

        assert len(scan1_assets) == 1 and scan1_assets[0].env == "UAT"
        assert scan2_assets == []
        assert len(scan3_assets) == 1 and scan3_assets[0].env == "Development"
