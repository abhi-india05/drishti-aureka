# Drishti — AI-Powered External Attack Surface & Supply Chain Intelligence Platform

Built for the **AU Small Finance Bank Hackathon (Use Case 4)**.

Drishti continuously discovers, attributes, classifies, monitors, and risk-prioritises an organisation's external attack surface and third-party supply chain—answering **what is exposed, what we depend on, what is vulnerable, what changed, and where the greatest risk sits.**

## Key Capabilities (P0 + P1 Complete)

### Security & Safety Foundations (P0)
- **Signed Scope Manifest & Scoped Network Transport**: Every collector and optional LLM call routes through `ScopeGuard` (`HMAC-SHA256` signed `scope.yaml`) and `core/scoped_http.py` (URL-derived `Host` header, CRLF rejection, single-resolution DNS pinning, peer IP verification, redirect denial, TLS verification, and response size caps).
- **Tamper-Evident Audit Chain & SQLite Reliability**: SHA-256 hash-chained `audit_log` (`verify_audit_chain()`), SQLite WAL mode with `PRAGMA foreign_keys=ON` and `busy_timeout=30000`, Docker named-volume persistence (`drishti_db`), startup interrupted-scan recovery (`core/recovery.py`), and transactional, checksum-verified database migrations (`core/migrations.py`, `db-migrate`).
- **Backport-Aware CVE Judge**: Parses distro package revisions (e.g., `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`), checks Ubuntu Security Tracker data, and suppresses patched backports (`Not applicable`) while retaining true CISA KEV / high-EPSS vulnerabilities.
- **Drishti Bench**: Evaluates `M1–M13` against `lab/ground_truth.yaml` with grouped cross-validation (`StratifiedGroupKFold`) and calibration reporting.

### P1 Intelligence & Executive Features
- **Analyst-in-the-Loop Attribution Feedback & Retraining (`FR-1.9`, `I-7`)**: Confirm, reject, or mark uncertain shadow-asset attributions with corrected labels, reasons, and notes; raw `pending_review` feedback is approved via `PATCH /feedback/{id}/review`, audited in `audit_log`, and retrained via `POST /models/attribution/retrain` with JSON-only model versioning and PRD `M2`/`M11` promotion gates.
- **Sortable & Filterable API Risk View (`FR-2.6`)**: Allow-listed `GET /apis` sorting (`risk_score`, `auth_type`, `env`, `api_type`, `documented`, `confidence`) with stable deterministic tie-breaking, filters, and environment-aware risk scoring.
- **Technology Version-Change Detection (`FR-3.5`)**: Compares immutable `EntityObservation` snapshots across consecutive completed scans, classifying upgrades, downgrades, and Ubuntu/Debian patch revisions with CVE added/removed deltas and `GET /changes`.
- **Static JS Library Fingerprinting & Offline OSV Matching (`FR-4.7`)**: Detects `jquery`, `lodash`, `bootstrap`, `angular`, `moment`, `dompurify`, and `handlebars` via URL patterns, static comment banners (`<= 16 KB`), and SHA-256 hashes (in-scope fetches capped at `256 KB`; out-of-scope CDNs are URL-only; **zero JavaScript execution**) matched against offline `data/cache/osv_js_seed.json`.
- **Historical Time-Travel Inventory & Attack Graph (`FR-5.6`, `I-6`)**: Chronological completed-scan navigation (`?scan_id=K` or `?scan=K`) reconstructing Overview, Assets, Infrastructure, APIs, Technologies, Vulnerabilities, Third Parties, Blast Radius, Attack Surface Graph, and Evidence strictly from immutable scan observations.
- **Regulatory Lens (`I-8`)**: Deterministic, versioned thematic mappings in `data/cache/compliance.yaml` across **RBI Cyber Security Framework for Banks**, **RBI Master Directions on IT Governance**, **RBI Master Directions on Outsourcing of IT Services**, **CERT-In Directions**, and **PCI DSS**—explicitly framed as indicative themes, never legal advice or compliance certification.
- **One-Page Printable Executive Board Brief (`FR-6.7`)**: Deterministic, offline-first executive brief (`GET /board-brief`) generated strictly from persisted scan data with a single-page `@media print` stylesheet.

## Scope, Safety & Synthetic-Data Disclosures

- **Authorised Targets Only**: Drishti refuses out-of-scope targets and disallowed techniques in code before opening sockets. Never scan real banking infrastructure without written authorisation.
- **Synthetic Data Disclosure**: The bundled Docker lab (`demobank.test` on `172.28.0.0/24`) and attribution ML training sets are synthetic demonstrations of methodology, not claims of real-world banking estate accuracy.
- **Regulatory Disclaimer**: Regulatory mappings are indicative thematic associations, not legal advice, compliance certification, or a determination of regulatory compliance. Verify applicable requirements against authoritative source documents.
- **Known Local Prototype Limitation**: The local FastAPI server does not enforce user authentication/RBAC and uses permissive CORS (`*`) for localhost development; do not expose port `8000` publicly without adding authentication and origin restrictions.

## Quickstart (16 GB Laptop / Docker Compose)

### 1. Configure Secret, Scope & Lab Certificates
```bash
printf 'SCOPE_SECRET=%s
LLM_PROVIDER=none
' "$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" > .env
cp scope.lab.example.yaml scope.yaml
bash lab/nginx/generate_certs.sh
docker compose up -d --build
docker compose exec drishti-api python -m drishti.cli scope-sign
```

### 2. Run Scans, Benchmarks & Checks
```bash
docker compose exec drishti-api python -m drishti.cli db-migrate
docker compose exec drishti-api python -m drishti.cli scan --mode lab
docker compose exec drishti-api python -m drishti.cli bench
docker compose exec drishti-api python -m drishti.cli audit-verify
```

### 3. Launch React Dashboard (`http://localhost:5173`)
```bash
cd frontend
npm ci
npm run dev
```

### 4. Demo Workflow (7-Minute Walkthrough)
1. **Overview & Regulatory Lens**: Review External Risk Score, Backport-Aware CVE Funnel, Regulatory Theme Summary, and Fix-First ranking.
2. **Shadow Assets & Feedback Loop**: Inspect `kyc-partner.demobank.test`, review top-3 Logistic Regression features, submit feedback, approve it, and view retraining readiness/version history.
3. **API Risk View & Infrastructure**: Sort APIs by `risk_score`, `auth_type`, or `env`; inspect undocumented `/internal/export` and Infrastructure/TLS inventory.
4. **Vulnerabilities & JS/OSV**: Contrast suppressed Ubuntu OpenSSH backports against applicable CISA KEV Apache findings and OSV-enriched jQuery findings.
5. **Attack Surface Graph & Blast Radius**: Inspect red attack paths (`AP-1`–`AP-6`) and vendor blast radius.
6. **Continuous Monitoring & Time-Travel**: Run `make diff-demo` to introduce `uat-forgotten.demobank.test`, view the Change Feed, then step backward to the prior scan using the chronological Time-Travel bar.
7. **Board Brief & Drishti Bench**: Open Tab `6. Board Brief` and click **Print / Save One-Page PDF**; verify `M1–M13` and tamper-evident `audit_log` on Tab `5`.

## Running Automated Tests
```bash
# Backend
cd backend && PYTHONPATH=. python -m pytest tests -v

# Frontend
cd frontend && npm test && npm run build && npm audit
```


---

## Threat Intelligence Foundation (Drishti v1.2)

Drishti v1.2 integrates a passive, evidence-first Threat Intelligence Engine into the existing EASM, vulnerability intelligence, and supply-chain workflow (Schema **v7**, **22** FastAPI routers / **60** routes, **8** UI tabs):

- **Supported IOC Types (`engines/threat_intel_ioc.py`):** IPv4, IPv6, Domain (IDN/Punycode-safe), canonicalized HTTP/HTTPS URL (without visiting), SHA-256, SHA-1, and MD5 hashes, plus validated CISA KEV CVE identifiers. All indicator values are rendered **defanged and non-clickable** in the UI.
- **Approved Source Adapters (`services/threat_intel_adapters.py`):**
  - `offline_fixture` — Curated synthetic demonstration IOCs (`data/cache/threat_intel_fixture.json`), clearly marked as synthetic.
  - `cisa_kev_fixture` — Curated offline CISA KEV catalog snapshot (`data/cache/cisa_kev_fixture.json`).
  - `cisa_kev_live` — Official public U.S. CISA Known Exploited Vulnerabilities JSON catalog (disabled unless `DRISHTI_TI_LIVE_ENABLED=true`).
  - `threatfox_public` — Public abuse.ch ThreatFox community IOC feed (CC0, disabled unless `DRISHTI_TI_LIVE_ENABLED=true`).
- **Feed Configuration & Offline Mode:** Live outbound feeds are **disabled by default** (`DRISHTI_TI_LIVE_ENABLED=false`). Offline mode works 100% air-gapped using `offline_fixture` and `cisa_kev_fixture`. Scheduled feed syncs reuse the v1.1 single-owner `SchedulerLease` (`DRISHTI_TI_SYNC_INTERVAL_MINUTES=360`) and isolate failures per source so feed errors never impact normal scanning.
- **Correlation & Confidence vs. Relevance (`engines/threat_intel_scoring.py`, `services/threat_intel_service.py`):** Correlates active indicators against observed assets (`exact_ip_match`, `exact_domain_match`, `normalized_domain_match`, `exact_url_match`), third-party vendors (`vendor_associated_context`), explicit technology fingerprints (`technology_associated_context`), and vulnerability findings (`cve_kev_match`). Strictly separates **Source Confidence** (source-supplied or `Unavailable`), **Match Quality**, and **Business Relevance** (explainable additive factors — never fabricated probabilities, never double-counting KEV + CVE severity).
- **Analyst Review & Governance:** Analysts disposition matches as `confirmed`, `rejected`, `inconclusive`, or `needs_investigation` with immutable `ThreatMatchReview` and hash-chained `AuditLog` entries. Rejecting a match never deletes the underlying IOC or evidence, and re-correlation never silently overwrites analyst decisions.
- **Data Retention & Expiry:** Indicators past `expires_at` automatically transition to `status="expired"` alongside their linked matches while retaining historical records for auditability.
- **Security Boundaries & Limitations:** Drishti NEVER accesses dark-web/criminal infrastructure, uses leaked credentials, probes or visits IOC URLs/IPs/domains, or follows untrusted HTTP redirects. Live feed transport enforces HTTPS-only pinned allowlist URLs, public-IP SSRF checks, TLS verification, response size limits, and conservative rate limits. External notification adapters (`email_stub`, `webhook_stub`, `siem_stub`) remain offline stubs. See `reports/DRISHTI_V1_2_DEMO_GUIDE.md` for the complete offline walkthrough.

---

## Final AU Bank Hackathon Release Additions (v1.3 / Master Consolidation)

Building on verified P0, P1, v1.1 (Reliability & Security Hardening), and v1.2 (Threat Intelligence Foundation), the final consolidated hackathon build reaches **Schema v8**, **24 FastAPI routers / 71 routes**, and **9 lazy-loaded UI tabs**:

- **SBOM & Software Supply-Chain Composition (`engines/sbom_engine.py`, `api/routers/sbom.py`, Tab `9. SBOM & Supply Chain`):** Offline CycloneDX 1.4/1.5 & SPDX 2.3 JSON ingestion, direct vs. transitive dependency depth tracking (honestly flagging incomplete transitive graphs), offline OSV/CVE vulnerability matching, license policy flags (`copyleft_review`, `unknown_license`), package typosquatting heuristics (`reqeusts` ~ `requests`), SHA-256 hash correlation into Threat Intelligence (`exact_hash_match`), and upstream-to-downstream supply-chain blast radius.
- **Asset Ownership Classification & Historical Timeline (`GET /assets/{asset_id}/history`):** Per-scan asset timeline, ownership classification (`confirmed_org`, `probable_org`, `shadow_it`, `vendor_managed`, `unattributed`), change feed, linked findings, SBOM components, and threat matches directly from Tab `2. Assets`.
- **SIEM / SOAR / ITSM Readiness & Operational Health (`api/routers/integrations.py`, `GET /operations/health`, Tab `7. Ops & Alerts -> Ops Health & SIEM/ITSM`):** Schema-versioned (`1.0`), HMAC-SHA256-signed normalized event envelopes, deduplicated delivery logs, retry handling, a built-in offline **Local Test Receiver**, and honest `unconfigured_external` status for unconfigured third-party connectors.
- **Threat Intel & NL Query Fixes:** Fixed `normalize_domain()` bare-IP rejection (`else:` branch), fixed `legacy.demobank.test/admin` exact URL correlation (`exact_url_match`), added `exact_hash_match` against SBOM SHA-256 digests, enriched Attack Surface Graph with `ThreatIntel` & `SbomComponent` nodes, enriched Executive Board Brief with TI/SBOM/Remediation posture, and extended deterministic NL exploration to `sbom_component` and `threat_match`.
- **One-Command Repeatable Offline Demo:** Run `PYTHONPATH=backend python scripts/run_offline_demo.py` or follow `reports/DRISHTI_MASTER_DEMO_GUIDE.md` and `reports/DRISHTI_MASTER_DEMO_SCRIPT.md`.
