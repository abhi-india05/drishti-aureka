import re
from pathlib import Path
import networkx as nx
import yaml
from drishti.llm.gateway import LlmGateway


def load_yaml_safe(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}


def assign_criticality_and_journeys(fqdn: str, cj_cfg: dict) -> tuple[int, list[str]]:
    low = fqdn.lower()
    for rule in cj_cfg.get("rules", []):
        if re.search(rule["pattern"], low):
            return int(rule["criticality"]), list(rule["journeys"])
    return 2, ["Corporate Web & Marketing"]


def compute_risk_score(
    kind: str,
    cvss: float | None,
    epss: float | None,
    kev: bool,
    env: str,
    criticality: int,
    journeys: list[str],
    journey_imp_map: dict,
    confidence: float,
    cdn_waf: str = "none",
    severity_hint: str = "Medium",
    reachability: str = "network",
) -> tuple[float, str, dict]:
    """Transparent, expert-weighted risk formula (0-100) with full per-factor breakdown."""
    if kind == "cve":
        X = 1.0 if kev else max(float(epss or 0.05), 0.05)
        S = float(cvss or 5.0) / 10.0
    else:
        sev_map = {"Critical": (0.95, 0.95), "High": (0.80, 0.80), "Medium": (0.55, 0.55), "Low": (0.25, 0.30)}
        X, S = sev_map.get(severity_hint, (0.55, 0.55))

    if reachability in ("local", "adjacent"):
        E = 0.2
    elif env in ("UAT", "QA", "Development", "Testing", "Sandbox"):
        E = 0.8
    elif criticality >= 5:
        E = 1.0
    else:
        E = 0.75

    if cdn_waf and cdn_waf != "none":
        E = max(0.2, round(E - 0.1, 2))

    C = criticality / 5.0
    B = max((journey_imp_map.get(j, 2) for j in journeys), default=2) / 5.0

    likelihood = round(0.40 * X + 0.30 * E + 0.30 * S, 4)
    impact = round(0.60 * C + 0.40 * B, 4)
    conf_factor = round(0.50 + 0.50 * max(0.0, min(1.0, confidence)), 4)
    risk = round(min(100.0, 100.0 * likelihood * impact * conf_factor), 1)

    if risk >= 70:
        band = "Critical"
    elif risk >= 50:
        band = "High"
    elif risk >= 25:
        band = "Medium"
    else:
        band = "Low"

    breakdown = {
        "exploitability_X": round(X, 3),
        "exposure_E": round(E, 3),
        "severity_S": round(S, 3),
        "asset_criticality_C": round(C, 3),
        "business_importance_B": round(B, 3),
        "confidence_factor": conf_factor,
        "likelihood": likelihood,
        "impact": impact,
        "formula": "100 * (0.4X + 0.3E + 0.3S) * (0.6C + 0.4B) * (0.5 + 0.5*conf)",
    }
    return risk, band, breakdown


def build_attack_surface_graph(
    org_name: str,
    assets: list,
    techs: list,
    findings: list,
    apis: list,
    third_parties: list,
    deps: list,
    attack_paths: list,
    threat_matches: list | None = None,
    sbom_components: list | None = None,
) -> tuple[nx.MultiDiGraph, dict]:
    G = nx.MultiDiGraph()
    org_id = "org:root"
    G.add_node(org_id, label=org_name, type="Organisation", risk=0.0, confidence=1.0)

    asset_map = {a.id: a for a in assets}
    tp_map = {t.id: t for t in third_parties}

    for a in assets:
        nid = f"asset:{a.id}"
        a_risk = max((f.risk_score for f in findings if f.asset_id == a.id and f.verdict in ("Applicable", "Likely")), default=0.0)
        G.add_node(
            nid, label=a.fqdn, type="ShadowAsset" if a.is_shadow else "Asset",
            env=a.env, risk=round(a_risk, 1), confidence=round(a.attribution_score, 2),
            subject_type="asset", subject_id=a.id,
        )
        G.add_edge(org_id, nid, relation="owns", confidence=round(a.attribution_score, 2))
        for j in (a.journeys or []):
            jid = f"journey:{j}"
            if jid not in G:
                G.add_node(jid, label=j, type="Journey", risk=0.0, confidence=1.0)
            G.add_edge(nid, jid, relation="supports", confidence=0.95)

    for t in techs:
        if t.asset_id not in asset_map:
            continue
        tid = f"tech:{t.id}"
        G.add_node(
            tid, label=f"{t.product} {t.version or ''}".strip(), type="Technology",
            risk=0.0, confidence=round(t.confidence, 2), subject_type="tech", subject_id=t.id,
        )
        G.add_edge(f"asset:{t.asset_id}", tid, relation="runs", confidence=round(t.confidence, 2))

    for f in findings:
        if f.verdict not in ("Applicable", "Likely"):
            continue
        fid = f"finding:{f.id}"
        label = f.cve_id if f.cve_id else f.kind.replace("_", " ").title()
        G.add_node(
            fid, label=label, type="CVE" if f.cve_id else "Finding",
            risk=round(f.risk_score, 1), confidence=round(f.confidence, 2),
            subject_type="finding", subject_id=f.id,
        )
        src = f"tech:{f.tech_id}" if f.tech_id and f"tech:{f.tech_id}" in G else f"asset:{f.asset_id}"
        G.add_edge(src, fid, relation="vulnerable_to", confidence=round(f.confidence, 2))

    for api in apis:
        if api.asset_id not in asset_map:
            continue
        aid = f"api:{api.id}"
        G.add_node(
            aid, label=f"{api.api_type}: {api.base_url.split('/')[-1] or '/'}", type="API",
            risk=round(api.risk_score, 1), confidence=round(api.confidence, 2),
            documented=api.documented, subject_type="api", subject_id=api.id,
        )
        G.add_edge(f"asset:{api.asset_id}", aid, relation="exposes", confidence=round(api.confidence, 2))

    for tp in third_parties:
        vid = f"vendor:{tp.id}"
        G.add_node(
            vid, label=tp.name, type="ThirdParty", category=tp.category,
            risk=round(tp.risk_score, 1), confidence=0.92, subject_type="third_party", subject_id=tp.id,
        )

    for d in deps:
        if d.asset_id in asset_map and d.third_party_id in tp_map:
            G.add_edge(
                f"asset:{d.asset_id}", f"vendor:{d.third_party_id}",
                relation=f"depends_on({d.kind})", confidence=round(d.confidence, 2),
            )

    # Mark attack-path edges for red highlighting in Cytoscape
    ap_edge_pairs: set[tuple[str, str]] = set()
    for ap in attack_paths:
        chain = ap.nodes or []
        for i in range(len(chain) - 1):
            ap_edge_pairs.add((chain[i], chain[i + 1]))
            ap_edge_pairs.add((chain[i + 1], chain[i]))

    for tm in (threat_matches or []):
        if getattr(tm, "status", "active") != "active" or getattr(tm, "disposition", "") == "rejected":
            continue
        tmid = f"ti:{tm.id}"
        G.add_node(tmid, type="ThreatIntel", label=f"TI: {tm.match_category}", source=tm.source_name, disposition=tm.disposition, risk=round(float(tm.business_relevance_score or 0.0), 1), is_synthetic=bool(tm.is_synthetic_fixture))
        if tm.asset_id and f"asset:{tm.asset_id}" in G: G.add_edge(tmid, f"asset:{tm.asset_id}", relation="matches_ioc", confidence=0.90)
        if tm.finding_id and f"finding:{tm.finding_id}" in G: G.add_edge(tmid, f"finding:{tm.finding_id}", relation="enriches_kev", confidence=0.95)
        if tm.third_party_id and f"vendor:{tm.third_party_id}" in G: G.add_edge(tmid, f"vendor:{tm.third_party_id}", relation="vendor_threat_context", confidence=0.85)

    for sc in (sbom_components or []):
        if not (getattr(sc, "vuln_ids", None) or getattr(sc, "is_typosquat_suspect", False) or getattr(sc, "license_policy_risk", "none") != "none"):
            continue
        scid = f"sbom:{sc.id}"
        G.add_node(scid, type="SbomComponent", label=f"{sc.name}@{sc.version}", ecosystem=sc.ecosystem, depth=sc.dependency_depth, risk=round(float(sc.risk_score or 0.0), 1))
        if sc.asset_id and f"asset:{sc.asset_id}" in G: G.add_edge(f"asset:{sc.asset_id}", scid, relation="includes_component", confidence=0.95)
        if sc.third_party_id and f"vendor:{sc.third_party_id}" in G: G.add_edge(f"vendor:{sc.third_party_id}", scid, relation="supplies_component", confidence=0.90)

    cy_nodes = [{"data": {"id": n, **attrs}} for n, attrs in G.nodes(data=True)]
    cy_edges = []
    for idx, (u, v, attrs) in enumerate(G.edges(data=True)):
        cy_edges.append({
            "data": {
                "id": f"e{idx}",
                "source": u,
                "target": v,
                "is_attack_path": (u, v) in ap_edge_pairs,
                **attrs,
            }
        })

    return G, {"nodes": cy_nodes, "edges": cy_edges}


def compute_vendor_blast_radius(G: nx.MultiDiGraph, vendor_id: int, assets: list, findings: list) -> dict:
    vid = f"vendor:{vendor_id}"
    if vid not in G:
        return {"vendor_id": vendor_id, "affected_assets": [], "affected_journeys": [], "total_risk_at_stake": 0.0}

    # Assets pointing to vendor via depends_on
    asset_nodes = [u for u, v in G.in_edges(vid) if u.startswith("asset:")]
    asset_ids = {int(n.split(":")[1]) for n in asset_nodes}
    affected_assets = [a for a in assets if a.id in asset_ids]
    journeys = sorted({j for a in affected_assets for j in (a.journeys or [])})
    total_risk = round(
        sum(f.risk_score for f in findings if f.asset_id in asset_ids and f.verdict in ("Applicable", "Likely")), 1
    )
    return {
        "vendor_id": vendor_id,
        "affected_assets": [{"id": a.id, "fqdn": a.fqdn, "env": a.env, "criticality": a.criticality} for a in affected_assets],
        "affected_journeys": journeys,
        "total_risk_at_stake": total_risk,
    }


def generate_attack_paths(
    assets: list, findings: list, apis: list, third_parties: list, deps: list, llm: LlmGateway | None = None
) -> list[dict]:
    """Deterministic pattern matcher for AP-1 through AP-6 with LLM-enriched narratives."""
    paths: list[dict] = []
    asset_map = {a.id: a for a in assets}
    tp_map = {t.id: t for t in third_parties}

    # AP-1: Script Supply Chain (missing SRI on high-criticality login/payment page)
    for d in deps:
        a = asset_map.get(d.asset_id)
        tp = tp_map.get(d.third_party_id)
        if a and tp and d.kind == "script" and d.has_sri is False and a.criticality >= 4:
            j = (a.journeys or ["Retail NetBanking"])[0]
            paths.append({
                "pattern": "AP-1",
                "title": f"Script Supply Chain Compromise: {tp.name} -> {a.fqdn} -> {j}",
                "nodes": [f"vendor:{tp.id}", f"asset:{a.id}", f"journey:{j}"],
                "likelihood": 0.85,
                "impact": 0.95,
                "score": 80.8,
                "default_narrative": (
                    f"1. Attacker compromises {tp.name} CDN script ({d.detail}). "
                    f"2. Because {a.fqdn} loads the script without Subresource Integrity (SRI), malicious JS executes inside customer {j} sessions (Magecart/credential skimming). "
                    f"Fix: Enforce SRI hashes and strict CSP script-src directives."
                ),
            })

    # AP-2: Dangling CNAME Subdomain Takeover
    for f in findings:
        if f.kind == "dangling_cname" and f.asset_id in asset_map:
            a = asset_map[f.asset_id]
            paths.append({
                "pattern": "AP-2",
                "title": f"Subdomain Takeover via Dangling CNAME on {a.fqdn}",
                "nodes": [f"asset:{a.id}", f"finding:{f.id}"],
                "likelihood": 0.80,
                "impact": 0.80,
                "score": 64.0,
                "default_narrative": (
                    f"1. {a.fqdn} delegates DNS via CNAME to an unclaimed third-party host. "
                    f"2. Attacker registers the unclaimed target to serve phishing content under the bank's trusted domain and steal scoped cookies. "
                    f"Fix: Delete the stale DNS CNAME immediately."
                ),
            })

    # AP-3: Permissive SPF Brand Email Spoofing
    for f in findings:
        if f.kind == "permissive_spf" and f.asset_id in asset_map:
            a = asset_map[f.asset_id]
            paths.append({
                "pattern": "AP-3",
                "title": f"Brand Email Spoofing via Permissive SPF on {a.fqdn}",
                "nodes": [f"asset:{a.id}", f"finding:{f.id}"],
                "likelihood": 0.78,
                "impact": 0.75,
                "score": 58.5,
                "default_narrative": (
                    f"1. Domain TXT record contains permissive '+all' SPF policy alongside third-party CRM/payment includes. "
                    f"2. Attackers forge bank-branded KYC/UPI phishing emails that bypass SPF checks. "
                    f"Fix: Tighten SPF to '-all' and enforce DMARC reject."
                ),
            })

    # AP-4: Vulnerable OSS JS Library on Customer Journey (CVE or OSV js_vuln)
    for f in findings:
        is_js_cve = f.kind == "cve" and f.verdict == "Applicable" and f.cve_id in ("CVE-2020-11022", "CVE-2020-11023")
        is_osv_js = f.kind == "js_vuln" and f.verdict in ("Applicable", "Likely")
        if is_js_cve or is_osv_js:
            a = asset_map.get(f.asset_id)
            if a and a.criticality >= 4:
                j = (a.journeys or ["Retail NetBanking"])[0]
                advisory_id = f.cve_id or (f.signals or {}).get("osv_id") or "OSV-JS"
                paths.append({
                    "pattern": "AP-4",
                    "title": f"Vulnerable OSS Library ({advisory_id}) on {a.fqdn} -> {j}",
                    "nodes": [f"asset:{a.id}", f"finding:{f.id}", f"journey:{j}"],
                    "likelihood": 0.72 if f.verdict == "Applicable" else 0.50,
                    "impact": 0.85,
                    "score": 61.2 if f.verdict == "Applicable" else 42.5,
                    "default_narrative": (
                        f"1. Customer-facing {a.fqdn} loads vulnerable JavaScript library ({advisory_id}). "
                        f"2. Client-side exploitation in {j} threatens customer sessions and data integrity. "
                        f"Fix: {f.remediation_action or 'Upgrade library to a patched release.'}"
                    ),
                })
                break

    # AP-5: Exposed Legacy / Non-Prod Critical KEV Pivot
    for f in findings:
        if f.kind == "cve" and f.verdict == "Applicable" and f.cve_id == "CVE-2021-41773":
            a = asset_map.get(f.asset_id)
            if a:
                j = (a.journeys or ["Legacy Core Portal"])[0]
                paths.append({
                    "pattern": "AP-5",
                    "title": f"Actively Exploited KEV RCE ({f.cve_id}) on {a.fqdn} -> {j}",
                    "nodes": [f"asset:{a.id}", f"finding:{f.id}", f"journey:{j}"],
                    "likelihood": 0.96,
                    "impact": 0.90,
                    "score": 86.4,
                    "default_narrative": (
                        f"1. Publicly exposed {a.fqdn} runs Apache HTTP Server 2.4.49 vulnerable to CISA KEV {f.cve_id} (EPSS 97.4%). "
                        f"2. Remote path traversal/RCE allows lateral pivot into {j}. Fix: Upgrade Apache immediately or decommission legacy portal."
                    ),
                })

    # AP-6: Undocumented & Unauthenticated API Exposure
    for api in apis:
        if not api.documented and api.auth_type == "none" and api.asset_id in asset_map:
            a = asset_map[api.asset_id]
            j = (a.journeys or ["Mobile & Partner APIs"])[0]
            paths.append({
                "pattern": "AP-6",
                "title": f"Undocumented Unauthenticated API ({api.base_url}) -> {j}",
                "nodes": [f"asset:{a.id}", f"api:{api.id}", f"journey:{j}"],
                "likelihood": 0.88,
                "impact": 0.92,
                "score": 81.0,
                "default_narrative": (
                    f"1. Passive JS bundle mining uncovered undocumented endpoint {api.base_url} absent from OpenAPI docs. "
                    f"2. Endpoint returns HTTP 200 without authentication, risking unauthorised customer data export from {j}. "
                    f"Fix: Require OAuth2/mTLS auth and register endpoint in API gateway."
                ),
            })

    # Optional LLM narrative refinement
    final_paths = []
    for p in sorted(paths, key=lambda x: x["score"], reverse=True):
        narr = p.pop("default_narrative")
        if llm is not None:
            resp, _ = llm.llm_json(
                system="Rewrite this banking supply-chain attack path into a crisp 3-sentence executive security narrative (Steps, Business Impact, Fix). Return JSON {narrative}.",
                user=f"{p['title']}: {narr}",
                fallback={"narrative": narr},
            )
            narr = str(resp.get("narrative", narr))
        p["narrative"] = narr
        final_paths.append(p)
    return final_paths
