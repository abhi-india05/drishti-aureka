import csv
from pathlib import Path
from drishti.collectors.dns_ct import (
    collect_dns_records,
    discover_subdomains_lab,
    discover_subdomains_passive_live,
)
from drishti.collectors.ports_infra import collect_infra_passive, scan_ports_lab
from drishti.collectors.web_tls import inspect_tls_cert, probe_http
from drishti.core.confidence import add_evidence
from drishti.core.models import Asset
from drishti.stages.context import ScanContext


def _load_known_inventory(lab_dir: Path) -> set[str]:
    inv_path = lab_dir / "known_inventory.csv"
    if not inv_path.exists():
        return set()
    known = set()
    with inv_path.open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("fqdn"):
                known.add(row["fqdn"].strip().lower())
    return known


def _fixture_assets(include_forgotten: bool = False) -> list[dict]:
    """Deterministic in-memory lab fixture matching docker-compose lab for fast offline pytest/CI."""
    rows = [
        {
            "fqdn": "www.demobank.test", "ip": "172.28.0.10",
            "dns_records": [
                {"rtype": "A", "value": "172.28.0.10"},
                {"rtype": "APEX_MX", "value": "10 mail-gw.securesaas.test."},
                {"rtype": "APEX_TXT", "value": "v=spf1 include:_spf.salesforce.com include:spf.razorpay.test +all"},
            ],
            "cert_info": {"present": True, "tls_version": "TLSv1.3", "subject_org": "Demo Bank Ltd", "sans": ["www.demobank.test", "netbanking.demobank.test", "kyc-partner.demobank.test"], "days_remaining": 364, "self_signed": True},
            "ports": [{"port": 80, "proto": "tcp", "service": "http", "banner": "nginx/1.27.0"}, {"port": 443, "proto": "tcp", "service": "https", "banner": "TLS/HTTPS"}],
            "http_meta": {
                "reachable": True, "url": "https://www.demobank.test", "status_code": 200,
                "title": "Demo Bank Ltd - Retail & Digital Banking",
                "headers": {"server": "nginx/1.27.0", "content-security-policy": "default-src 'self' http://vendor-cdn.demobank.test:8001 https://cdn.jsdelivr.net"},
                "scripts": [{"src": "http://vendor-cdn.demobank.test:8001/cdn/jquery-3.4.1.min.js", "integrity": None, "host": "vendor-cdn.demobank.test:8001"}],
                "links": ["https://netbanking.demobank.test", "https://kyc-partner.demobank.test"],
                "meta": {"analytics-id": "GTM-DEMOBANK01"}, "js_urls": [], "body_snippet": "Welcome to Demo Bank Ltd Retail Banking",
            },
        },
        {
            "fqdn": "netbanking.demobank.test", "ip": "172.28.0.10",
            "dns_records": [{"rtype": "A", "value": "172.28.0.10"}],
            "cert_info": {"present": True, "tls_version": "TLSv1.3", "subject_org": "Demo Bank Ltd", "sans": ["www.demobank.test", "netbanking.demobank.test", "kyc-partner.demobank.test"], "days_remaining": 364, "self_signed": True},
            "ports": [{"port": 80, "proto": "tcp", "service": "http", "banner": "nginx/1.27.0"}, {"port": 443, "proto": "tcp", "service": "https", "banner": "TLS/HTTPS"}],
            "http_meta": {
                "reachable": True, "url": "https://netbanking.demobank.test", "status_code": 200,
                "title": "Demo Bank NetBanking Login",
                "headers": {"server": "nginx/1.27.0", "content-security-policy": "default-src 'self' http://vendor-cdn.demobank.test:8001 https://checkout.razorpay.com"},
                "scripts": [
                    {"src": "http://vendor-cdn.demobank.test:8001/cdn/analytics-widget.js", "integrity": None, "host": "vendor-cdn.demobank.test:8001"},
                    {"src": "http://vendor-cdn.demobank.test:8001/cdn/jquery-3.4.1.min.js", "integrity": None, "host": "vendor-cdn.demobank.test:8001"},
                ],
                "links": [], "meta": {"analytics-id": "GTM-DEMOBANK01"},
                "js_urls": ["http://api.demobank.test:8001/internal/export", "http://api.demobank.test:8001/v2/accounts"],
                "body_snippet": "Demo Bank NetBanking & UPI Login Customer ID Password",
            },
        },
        {
            "fqdn": "kyc-partner.demobank.test", "ip": "172.28.0.10",
            "dns_records": [{"rtype": "A", "value": "172.28.0.10"}],
            "cert_info": {"present": True, "tls_version": "TLSv1.3", "subject_org": "Demo Bank Ltd", "sans": ["www.demobank.test", "netbanking.demobank.test", "kyc-partner.demobank.test"], "days_remaining": 364, "self_signed": True},
            "ports": [{"port": 443, "proto": "tcp", "service": "https", "banner": "TLS/HTTPS"}],
            "http_meta": {
                "reachable": True, "url": "https://kyc-partner.demobank.test", "status_code": 200,
                "title": "Demo Bank Video eKYC Onboarding Portal",
                "headers": {"server": "nginx/1.27.0"}, "scripts": [], "links": [],
                "meta": {"analytics-id": "GTM-DEMOBANK01"}, "js_urls": [],
                "body_snippet": "Demo Bank Partner eKYC Portal shadow onboarding service operated for Demo Bank Ltd",
            },
        },
        {
            "fqdn": "uat.demobank.test", "ip": "172.28.0.10",
            "dns_records": [{"rtype": "A", "value": "172.28.0.10"}],
            "cert_info": {"present": True, "tls_version": "TLSv1.3", "subject_org": "Demo Bank NonProd", "sans": ["uat.demobank.test", "dev.demobank.test", "qa.demobank.test"], "days_remaining": 14, "self_signed": True},
            "ports": [{"port": 80, "proto": "tcp", "service": "http", "banner": "nginx/1.27.0"}, {"port": 443, "proto": "tcp", "service": "https", "banner": "TLS/HTTPS"}],
            "http_meta": {"reachable": True, "url": "https://uat.demobank.test", "status_code": 200, "title": "Demo Bank UAT Staging Portal", "headers": {"server": "nginx/1.27.0", "x-robots-tag": "noindex, nofollow", "x-debug-env": "UAT-Staging"}, "scripts": [], "links": [], "meta": {}, "js_urls": [], "body_snippet": "UAT Environment Internal Testing Only"},
        },
        {
            "fqdn": "dev.demobank.test", "ip": "172.28.0.10",
            "dns_records": [{"rtype": "A", "value": "172.28.0.10"}],
            "cert_info": {"present": True, "tls_version": "TLSv1.3", "subject_org": "Demo Bank NonProd", "sans": ["uat.demobank.test", "dev.demobank.test", "qa.demobank.test"], "days_remaining": 14, "self_signed": True},
            "ports": [{"port": 80, "proto": "tcp", "service": "http", "banner": "nginx/1.27.0"}],
            "http_meta": {"reachable": True, "url": "http://dev.demobank.test", "status_code": 200, "title": "Demo Bank Dev Sandbox", "headers": {"server": "nginx/1.27.0", "x-robots-tag": "noindex", "x-debug-env": "Development"}, "scripts": [], "links": [], "meta": {}, "js_urls": [], "body_snippet": "Development Build Stack Trace Enabled"},
        },
        {
            "fqdn": "qa.demobank.test", "ip": "172.28.0.10",
            "dns_records": [{"rtype": "A", "value": "172.28.0.10"}],
            "cert_info": {"present": True, "tls_version": "TLSv1.3", "subject_org": "Demo Bank NonProd", "sans": ["uat.demobank.test", "dev.demobank.test", "qa.demobank.test"], "days_remaining": 14, "self_signed": True},
            "ports": [{"port": 80, "proto": "tcp", "service": "http", "banner": "nginx/1.27.0"}],
            "http_meta": {"reachable": True, "url": "http://qa.demobank.test", "status_code": 200, "title": "Demo Bank QA Test Bed", "headers": {"server": "nginx/1.27.0", "x-robots-tag": "noindex"}, "scripts": [], "links": [], "meta": {}, "js_urls": [], "body_snippet": "QA Verification Environment"},
        },
        {
            "fqdn": "legacy.demobank.test", "ip": "172.28.0.11",
            "dns_records": [{"rtype": "A", "value": "172.28.0.11"}],
            "cert_info": {"present": False},
            "ports": [{"port": 80, "proto": "tcp", "service": "http", "banner": "Apache httpd 2.4.49"}],
            "http_meta": {"reachable": True, "url": "http://legacy.demobank.test", "status_code": 200, "title": "Legacy Banking Portal", "headers": {"server": "Apache/2.4.49 (Unix)"}, "scripts": [], "links": ["http://legacy.demobank.test/admin"], "meta": {}, "js_urls": [], "admin_exposed": True, "observed_paths": ["/", "/admin"], "body_snippet": "It works! Demo Bank Legacy Portal"},
        },
        {
            "fqdn": "ssh.demobank.test", "ip": "172.28.0.12",
            "dns_records": [{"rtype": "A", "value": "172.28.0.12"}],
            "cert_info": {"present": False},
            "ports": [{"port": 22, "proto": "tcp", "service": "ssh", "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"}],
            "http_meta": {"reachable": False},
        },
        {
            "fqdn": "api.demobank.test", "ip": "172.28.0.13",
            "dns_records": [{"rtype": "A", "value": "172.28.0.13"}],
            "cert_info": {"present": False},
            "ports": [{"port": 8001, "proto": "tcp", "service": "http-api", "banner": "uvicorn"}],
            "http_meta": {"reachable": True, "url": "http://api.demobank.test:8001/v1/health", "status_code": 200, "title": "Demo Bank API Gateway", "headers": {"server": "uvicorn"}, "scripts": [], "links": [], "meta": {}, "js_urls": [], "body_snippet": "demobank-api"},
        },
        {
            "fqdn": "docs.demobank.test", "ip": None,
            "dns_records": [{"rtype": "CNAME", "value": "demobank-docs.s3.amazonaws.com."}],
            "cert_info": {"present": False}, "ports": [], "http_meta": {"reachable": False},
        },
        {
            "fqdn": "promo.demobank.test", "ip": None,
            "dns_records": [{"rtype": "CNAME", "value": "unclaimed-landing.vendor-pages.test."}],
            "cert_info": {"present": False}, "ports": [], "http_meta": {"reachable": False},
        },
    ]
    if include_forgotten:
        rows.append({
            "fqdn": "uat-forgotten.demobank.test", "ip": "172.28.0.20",
            "dns_records": [{"rtype": "A", "value": "172.28.0.20"}],
            "cert_info": {"present": False},
            "ports": [{"port": 80, "proto": "tcp", "service": "http", "banner": "nginx/1.27.0"}],
            "http_meta": {"reachable": True, "url": "http://uat-forgotten.demobank.test", "status_code": 200, "title": "Forgotten UAT Container", "headers": {"server": "nginx/1.27.0"}, "scripts": [], "links": [], "meta": {}, "js_urls": [], "body_snippet": "Forgotten UAT Staging Server"},
        })
    return rows


def run(ctx: ScanContext) -> int:
    known_inventory = _load_known_inventory(ctx.settings.lab_dir)
    seen_fqdns: set[str] = set()

    if ctx.mode == "fixture":
        items = _fixture_assets(include_forgotten=ctx.fixture_extra_forgotten)
        for item in items:
            ctx.guard.require("fixture_discover", item["fqdn"], technique="passive")
            infra, _ = collect_infra_passive(
                item["ip"], item["fqdn"], item["dns_records"], (item["http_meta"].get("headers") or {}), ctx.guard, "lab"
            )
            asset = ctx.db.query(Asset).filter(Asset.fqdn == item["fqdn"]).first()
            if asset is None:
                asset = Asset(
                    fqdn=item["fqdn"],
                    first_seen_scan=ctx.scan_id,
                    last_seen_scan=ctx.scan_id,
                    status="active",
                )
                ctx.db.add(asset)
            asset.ip = item["ip"]
            asset.dns_records = item["dns_records"]
            asset.cert_info = item["cert_info"]
            asset.ports = item["ports"]
            asset.http_meta = item["http_meta"]
            asset.infra_info = infra
            asset.in_inventory = item["fqdn"] in known_inventory
            asset.last_seen_scan = ctx.scan_id
            asset.status = "active"
            ctx.db.flush()
            add_evidence(ctx.db, ctx.scan_id, "asset", asset.id, "ct_dns_fixture", "discovery", {"fqdn": asset.fqdn, "ip": asset.ip, "dns_count": len(asset.dns_records)}, 0.95)
            seen_fqdns.add(asset.fqdn)
    else:
        primary_domain = ctx.guard.domains[0]
        if ctx.mode == "lab":
            candidates, _ = discover_subdomains_lab(primary_domain, ctx.guard, ctx.settings.dns_server)
            dns_srv = ctx.settings.dns_server
        else:
            candidates, _ = discover_subdomains_passive_live(primary_domain, ctx.guard)
            dns_srv = None

        for cand in candidates:
            fqdn = cand["fqdn"]
            ip, dns_records = collect_dns_records(fqdn, ctx.guard, dns_server=dns_srv)
            cert_info = inspect_tls_cert(fqdn, ctx.guard) if ip else {"present": False}
            http_meta = probe_http(fqdn, ctx.guard, mode=ctx.mode) if ip else {"reachable": False}
            infra, passive_ports = collect_infra_passive(
                ip, fqdn, dns_records, (http_meta.get("headers") or {}), ctx.guard, ctx.mode
            )
            ports = scan_ports_lab(ip, fqdn, ctx.guard) if (ctx.mode == "lab" and ip) else passive_ports

            asset = ctx.db.query(Asset).filter(Asset.fqdn == fqdn).first()
            if asset is None:
                asset = Asset(fqdn=fqdn, first_seen_scan=ctx.scan_id, last_seen_scan=ctx.scan_id, status="active")
                ctx.db.add(asset)
            asset.ip = ip
            asset.dns_records = dns_records
            asset.cert_info = cert_info
            asset.infra_info = infra
            asset.ports = ports
            asset.http_meta = http_meta
            asset.in_inventory = fqdn in known_inventory
            asset.last_seen_scan = ctx.scan_id
            asset.status = "active"
            ctx.db.flush()
            add_evidence(ctx.db, ctx.scan_id, "asset", asset.id, "dns_ct", "discovery", {"sources": cand["sources"], "ip": ip, "dns": dns_records[:6]}, 0.92)
            seen_fqdns.add(fqdn)

    # Mark missing previously-active assets as gone
    for stale in ctx.db.query(Asset).filter(Asset.status == "active").all():
        if stale.fqdn not in seen_fqdns:
            stale.status = "gone"
    ctx.db.commit()
    return len(seen_fqdns)
