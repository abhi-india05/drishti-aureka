import re
from urllib.parse import urlparse
from drishti.core.confidence import add_evidence
from drishti.core.models import ApiEndpoint, Asset, Finding
from drishti.core.scope_guard import OutOfScopeError
from drishti.core.scoped_http import scoped_request
from drishti.stages.context import ScanContext


NONPROD_ENVS = {"UAT", "QA", "Development", "Testing", "Sandbox"}


def compute_api_risk_score(
    *,
    api_type: str,
    auth_type: str,
    documented: bool,
    env: str = "Production",
    introspection_enabled: bool = False,
) -> float:
    """Deterministic, explainable API risk score (0..100).

    Base score preserves existing Production lab baselines:
      - Undocumented & unauthenticated REST: 86.0 (auth required: 62.0)
      - GraphQL with introspection enabled: 74.0
      - SOAP with unknown auth: 58.0
      - Documented REST with bearer/auth: 38.0 (unauthenticated: 76.0)
    Exposed non-production environments (UAT/QA/Dev/Testing/Sandbox) add +8.0 (capped at 100.0).
    """
    t = api_type.upper()
    auth = (auth_type or "unknown").lower()
    if not documented:
        base = 86.0 if auth == "none" else 62.0
    elif t == "GRAPHQL" and introspection_enabled:
        base = 74.0
    elif t == "SOAP":
        base = 58.0 if auth in ("unknown", "none") else 42.0
    else:
        base = 76.0 if auth == "none" else 38.0

    env_bonus = 8.0 if env in NONPROD_ENVS else 0.0
    return round(min(100.0, base + env_bonus), 1)


def _upsert_api(ctx: ScanContext, asset_id: int, api_type: str, base_url: str, **kwargs) -> ApiEndpoint:
    obj = ctx.db.query(ApiEndpoint).filter(
        ApiEndpoint.asset_id == asset_id, ApiEndpoint.api_type == api_type, ApiEndpoint.base_url == base_url
    ).first()
    if obj is None:
        obj = ApiEndpoint(
            asset_id=asset_id, api_type=api_type, base_url=base_url,
            first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active", **kwargs,
        )
        ctx.db.add(obj)
        ctx.db.flush()
    else:
        for k, v in kwargs.items():
            setattr(obj, k, v)
        obj.last_seen_scan = ctx.scan_id
        obj.status = "active"
    return obj


def run(ctx: ScanContext) -> int:
    assets = ctx.db.query(Asset).filter(Asset.status == "active").all()
    asset_by_fqdn = {a.fqdn: a for a in assets}

    # Mine JS-referenced API URLs from all discovered web pages
    mined_urls: list[tuple[str, str]] = []
    for a in assets:
        for u in (a.http_meta or {}).get("js_urls", []):
            mined_urls.append((u, a.fqdn))

    count = 0
    for a in assets:
        documented_paths: set[str] = set()

        if ctx.mode == "fixture" and a.fqdn == "api.demobank.test":
            # Documented REST
            rest = _upsert_api(
                ctx, a.id, "REST", "http://api.demobank.test:8001/v2/accounts",
                version="2.1.0", docs_url="http://api.demobank.test:8001/openapi.json",
                auth_type="bearer", exposure="public", documented=True,
                endpoints=["GET /v1/health", "GET /v2/accounts"], risk_score=compute_api_risk_score(api_type="REST", auth_type="bearer", documented=True, env=a.env), confidence=0.95,
            )
            documented_paths.update({"/v1/health", "/v2/accounts"})
            add_evidence(ctx.db, ctx.scan_id, "api", rest.id, "openapi_probe", "openapi_parse", {"docs": rest.docs_url, "endpoints": rest.endpoints}, 0.95)

            # GraphQL with introspection enabled
            gql = _upsert_api(
                ctx, a.id, "GraphQL", "http://api.demobank.test:8001/graphql",
                version="graphql", docs_url="http://api.demobank.test:8001/graphql",
                auth_type="none", exposure="public", documented=True,
                endpoints=["Query.customer", "Query.loanApplications"], risk_score=compute_api_risk_score(api_type="GraphQL", auth_type="none", documented=True, env=a.env, introspection_enabled=True), confidence=0.95,
            )
            add_evidence(ctx.db, ctx.scan_id, "api", gql.id, "graphql_probe", "introspection", {"introspection_enabled": True, "types": ["Query", "Customer"]}, 0.95)
            f_gql = ctx.db.query(Finding).filter(Finding.asset_id == a.id, Finding.kind == "graphql_introspection").first()
            if f_gql is None:
                f_gql = Finding(
                    kind="graphql_introspection", asset_id=a.id,
                    title=f"GraphQL introspection enabled without auth on {a.fqdn}/graphql",
                    verdict="Applicable", confidence=0.95, severity="Medium",
                    rationale="Read-only GraphQL __schema introspection query returned full API type definitions.",
                    remediation_action=f"Disable GraphQL introspection in production on {a.fqdn} and require OAuth2",
                    first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                )
                ctx.db.add(f_gql)
                ctx.db.flush()
            add_evidence(ctx.db, ctx.scan_id, "finding", f_gql.id, "graphql_probe", "introspection", {"endpoint": gql.base_url}, 0.95)

            # SOAP with exposed WSDL
            soap = _upsert_api(
                ctx, a.id, "SOAP", "http://api.demobank.test:8001/service",
                version="1.1", docs_url="http://api.demobank.test:8001/service?wsdl",
                auth_type="unknown", exposure="public", documented=True,
                endpoints=["GetAccountBalance", "InitiateNEFTTransfer"], risk_score=compute_api_risk_score(api_type="SOAP", auth_type="unknown", documented=True, env=a.env), confidence=0.92,
            )
            add_evidence(ctx.db, ctx.scan_id, "api", soap.id, "wsdl_probe", "xml_parse", {"wsdl": soap.docs_url, "operations": soap.endpoints}, 0.92)
            count += 3

        elif ctx.mode == "lab" and a.fqdn.startswith("api."):
            base = f"http://{a.fqdn}:8001"
            ctx.guard.require("api_doc_probe", a.fqdn, technique="active_lab")
            # 1. OpenAPI / REST
            try:
                r = scoped_request(
                    ctx.guard, "api_openapi_probe", f"{base}/openapi.json",
                    technique="active_lab", timeout=4.0,
                )
                if r.status_code == 200:
                    spec = r.json()
                    paths = list(spec.get("paths", {}).keys())
                    documented_paths.update(paths)
                    r_auth = scoped_request(
                        ctx.guard, "api_auth_probe", f"{base}/v2/accounts",
                        technique="active_lab", timeout=4.0,
                    )
                    auth = "bearer" if r_auth.status_code == 401 else "none"
                    rest = _upsert_api(
                        ctx, a.id, "REST", f"{base}/v2/accounts",
                        version=spec.get("info", {}).get("version", "1.0"),
                        docs_url=f"{base}/openapi.json", auth_type=auth, exposure="public",
                        documented=True, endpoints=paths, risk_score=compute_api_risk_score(api_type="REST", auth_type=auth, documented=True, env=a.env), confidence=0.95,
                    )
                    add_evidence(ctx.db, ctx.scan_id, "api", rest.id, "openapi_probe", "openapi_parse", {"paths": paths, "auth_status": r_auth.status_code}, 0.95)
                    count += 1
            except OutOfScopeError:
                raise
            except Exception:
                pass

            # 2. GraphQL Introspection (single read-only POST)
            try:
                rg = scoped_request(
                    ctx.guard, "api_graphql_probe", f"{base}/graphql",
                    technique="active_lab", method="POST",
                    json_body={"query": "{ __schema { types { name } } }"}, timeout=4.0,
                )
                if rg.status_code == 200 and "__schema" in rg.text:
                    types = [t["name"] for t in rg.json().get("data", {}).get("__schema", {}).get("types", [])]
                    gql = _upsert_api(
                        ctx, a.id, "GraphQL", f"{base}/graphql",
                        version="graphql", docs_url=f"{base}/graphql", auth_type="none",
                        exposure="public", documented=True, endpoints=types, risk_score=compute_api_risk_score(api_type="GraphQL", auth_type="none", documented=True, env=a.env, introspection_enabled=True), confidence=0.95,
                    )
                    add_evidence(ctx.db, ctx.scan_id, "api", gql.id, "graphql_probe", "introspection", {"types": types}, 0.95)
                    f_gql = ctx.db.query(Finding).filter(Finding.asset_id == a.id, Finding.kind == "graphql_introspection").first()
                    if f_gql is None:
                        f_gql = Finding(
                            kind="graphql_introspection", asset_id=a.id,
                            title=f"GraphQL introspection enabled without auth on {a.fqdn}/graphql",
                            verdict="Applicable", confidence=0.95, severity="Medium",
                            rationale="Read-only GraphQL __schema introspection query returned full API type definitions.",
                            remediation_action=f"Disable GraphQL introspection in production on {a.fqdn} and require OAuth2",
                            first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                        )
                        ctx.db.add(f_gql)
                        ctx.db.flush()
                    add_evidence(ctx.db, ctx.scan_id, "finding", f_gql.id, "graphql_probe", "introspection", {"types": types}, 0.95)
                    count += 1
            except OutOfScopeError:
                raise
            except Exception:
                pass

            # 3. SOAP WSDL
            try:
                rw = scoped_request(
                    ctx.guard, "api_wsdl_probe", f"{base}/service?wsdl",
                    technique="active_lab", timeout=4.0,
                )
                if rw.status_code == 200 and "definitions" in rw.text:
                    ops = re.findall(r'operation\s+name="([^"]+)"', rw.text)
                    soap = _upsert_api(
                        ctx, a.id, "SOAP", f"{base}/service",
                        version="1.1", docs_url=f"{base}/service?wsdl", auth_type="unknown",
                        exposure="public", documented=True, endpoints=ops, risk_score=compute_api_risk_score(api_type="SOAP", auth_type="unknown", documented=True, env=a.env), confidence=0.92,
                    )
                    add_evidence(ctx.db, ctx.scan_id, "api", soap.id, "wsdl_probe", "xml_parse", {"wsdl": soap.docs_url, "operations": ops}, 0.92)
                    count += 1
            except OutOfScopeError:
                raise
            except Exception:
                pass

        # 4. Undocumented APIs discovered via passive JS bundle mining
        for url, source_fqdn in mined_urls:
            parsed = urlparse(url)
            if parsed.hostname == a.fqdn and parsed.path not in documented_paths and "/cdn/" not in parsed.path:
                auth_type = "none"
                if ctx.mode == "lab":
                    try:
                        r_test = scoped_request(
                            ctx.guard, "api_endpoint_probe", url,
                            technique="active_lab", timeout=3.0,
                        )
                        auth_type = "none" if r_test.status_code == 200 else "required"
                    except OutOfScopeError:
                        raise
                    except Exception:
                        pass
                undoc = _upsert_api(
                    ctx, a.id, "REST", url, version="undocumented", docs_url=None,
                    auth_type=auth_type, exposure="public", documented=False,
                    endpoints=[f"GET {parsed.path}"], risk_score=compute_api_risk_score(api_type="REST", auth_type=auth_type, documented=False, env=a.env), confidence=0.90,
                )
                add_evidence(ctx.db, ctx.scan_id, "api", undoc.id, "js_miner", "undocumented_endpoint", {"url": url, "mined_from": source_fqdn, "auth": auth_type}, 0.90)
                f_un = ctx.db.query(Finding).filter(Finding.asset_id == a.id, Finding.kind == "undocumented_api").first()
                if f_un is None:
                    f_un = Finding(
                        kind="undocumented_api", asset_id=a.id,
                        title=f"Undocumented unauthenticated API endpoint discovered: {parsed.path} on {a.fqdn}",
                        verdict="Applicable", confidence=0.90, severity="Critical",
                        rationale=f"Endpoint {url} was mined from client JS on {source_fqdn} but is absent from OpenAPI spec and returned HTTP 200 without auth.",
                        remediation_action=f"Enforce authentication on {parsed.path} and register it in the API gateway schema",
                        first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active",
                    )
                    ctx.db.add(f_un)
                    ctx.db.flush()
                add_evidence(ctx.db, ctx.scan_id, "finding", f_un.id, "js_miner", "undocumented_endpoint", {"url": url, "mined_from": source_fqdn}, 0.90)
                count += 1

    ctx.db.commit()
    return count
