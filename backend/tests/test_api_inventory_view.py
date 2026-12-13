from pathlib import Path
from fastapi.testclient import TestClient

from drishti.core.db import get_db, get_session_factory
from drishti.core.models import ApiEndpoint, Asset, EntityObservation, Scan
from drishti.main import app
from drishti.stages.s03_api_inventory import compute_api_risk_score


def test_deterministic_api_risk_formula_preserves_prod_and_elevates_nonprod():
    assert compute_api_risk_score(api_type="REST", auth_type="bearer", documented=True, env="Production") == 38.0
    assert compute_api_risk_score(api_type="GraphQL", auth_type="none", documented=True, env="Production", introspection_enabled=True) == 74.0
    assert compute_api_risk_score(api_type="SOAP", auth_type="unknown", documented=True, env="Production") == 58.0
    assert compute_api_risk_score(api_type="REST", auth_type="none", documented=False, env="Production") == 86.0
    assert compute_api_risk_score(api_type="REST", auth_type="required", documented=False, env="Production") == 62.0

    # Non-production exposure adds +8.0 deterministically (capped at 100.0)
    assert compute_api_risk_score(api_type="REST", auth_type="bearer", documented=True, env="UAT") == 46.0
    assert compute_api_risk_score(api_type="REST", auth_type="none", documented=False, env="Development") == 94.0


def test_api_sorting_filtering_tie_breaking_validation_and_historical_scans(tmp_path: Path):
    SessionLocal = get_session_factory(f"sqlite:///{tmp_path / 'apis.db'}")

    def _override_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with SessionLocal() as db:
            s1 = Scan(mode="fixture", status="completed", stats={})
            s2 = Scan(mode="fixture", status="completed", stats={})
            db.add_all([s1, s2])
            db.flush()

            a_prod = Asset(fqdn="api.demobank.test", env="Production", first_seen_scan=s1.id, last_seen_scan=s2.id, status="active")
            a_uat = Asset(fqdn="uat-api.demobank.test", env="UAT", first_seen_scan=s1.id, last_seen_scan=s2.id, status="active")
            a_dev = Asset(fqdn="dev-api.demobank.test", env="Development", first_seen_scan=s2.id, last_seen_scan=s2.id, status="active")
            db.add_all([a_prod, a_uat, a_dev])
            db.flush()

            # Two APIs with identical risk_score=74.0 to test deterministic tie-breaking by id
            api1 = ApiEndpoint(
                asset_id=a_prod.id, api_type="REST", base_url="http://api.demobank.test/v2/accounts",
                auth_type="bearer", exposure="public", documented=True, risk_score=38.0, confidence=0.95,
                first_seen_scan=s1.id, last_seen_scan=s2.id, status="active",
            )
            api2 = ApiEndpoint(
                asset_id=a_prod.id, api_type="GraphQL", base_url="http://api.demobank.test/graphql",
                auth_type="none", exposure="public", documented=True, risk_score=74.0, confidence=0.95,
                first_seen_scan=s1.id, last_seen_scan=s2.id, status="active",
            )
            api3 = ApiEndpoint(
                asset_id=a_uat.id, api_type="SOAP", base_url="http://uat-api.demobank.test/service",
                auth_type="none", exposure="public", documented=True, risk_score=74.0, confidence=0.90,
                first_seen_scan=s1.id, last_seen_scan=s2.id, status="active",
            )
            api4 = ApiEndpoint(
                asset_id=a_dev.id, api_type="REST", base_url="http://dev-api.demobank.test/internal/export",
                auth_type="unknown", exposure="public", documented=False, risk_score=94.0, confidence=0.90,
                first_seen_scan=s2.id, last_seen_scan=s2.id, status="active",
            )
            db.add_all([api1, api2, api3, api4])
            db.flush()

            # Persist immutable Scan 1 observations (only a_prod, a_uat and api1, api2, api3)
            for a in (a_prod, a_uat):
                db.add(EntityObservation(
                    scan_id=s1.id, entity_type="asset", entity_id=a.id,
                    snapshot={"fqdn": a.fqdn, "env": a.env, "status": "active", "first_seen_scan": s1.id, "last_seen_scan": s1.id},
                ))
            for x in (api1, api2, api3):
                db.add(EntityObservation(
                    scan_id=s1.id, entity_type="api", entity_id=x.id,
                    snapshot={
                        "asset_id": x.asset_id, "api_type": x.api_type, "base_url": x.base_url,
                        "auth_type": x.auth_type, "exposure": x.exposure, "documented": x.documented,
                        "endpoints": [], "risk_score": x.risk_score, "confidence": x.confidence,
                        "first_seen_scan": s1.id, "last_seen_scan": s1.id, "status": "active",
                    },
                ))
            db.commit()
            s1_id = s1.id
            ids = (api1.id, api2.id, api3.id, api4.id)

        client = TestClient(app)

        # 1. Invalid sort_by or sort_dir rejected with 422
        assert client.get("/apis", params={"sort_by": "risk_score; DROP TABLE apis"}).status_code == 422
        assert client.get("/apis", params={"sort_dir": "sideways"}).status_code == 422

        # 2. Default sort: risk_score desc with stable deterministic tie-breaker (id asc)
        r_def = client.get("/apis").json()
        assert [x["id"] for x in r_def] == [ids[3], ids[1], ids[2], ids[0]]
        # Repeated call yields identical order
        assert [x["id"] for x in client.get("/apis").json()] == [ids[3], ids[1], ids[2], ids[0]]

        # 3. Sort by auth_type asc: bearer -> none (tied at 74.0 -> id asc) -> unknown
        r_auth = client.get("/apis", params={"sort_by": "auth_type", "sort_dir": "asc"}).json()
        assert [x["auth_type"] for x in r_auth] == ["bearer", "none", "none", "unknown"]
        assert [x["id"] for x in r_auth] == [ids[0], ids[1], ids[2], ids[3]]

        # 4. Sort by env asc: Development -> Production (higher risk first!) -> UAT
        r_env = client.get("/apis", params={"sort_by": "env", "sort_dir": "asc"}).json()
        assert [x["env"] for x in r_env] == ["Development", "Production", "Production", "UAT"]
        assert r_env[1]["risk_score"] >= r_env[2]["risk_score"]

        # 5. Filters: env, auth_type, api_type, documented
        r_filt = client.get("/apis", params={"env": "UAT", "auth_type": "none"}).json()
        assert len(r_filt) == 1 and r_filt[0]["id"] == ids[2]

        r_undoc = client.get("/apis", params={"documented": "false"}).json()
        assert len(r_undoc) == 1 and r_undoc[0]["id"] == ids[3]

        # 6. Historical scan_id=s1 returns strictly Scan 1 APIs (excludes api4 added in Scan 2)
        r_hist = client.get("/apis", params={"scan_id": s1_id, "sort_by": "risk_score", "sort_dir": "desc"}).json()
        assert [x["id"] for x in r_hist] == [ids[1], ids[2], ids[0]]
    finally:
        app.dependency_overrides.pop(get_db, None)
