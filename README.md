# Drishti — AI-Powered External Attack Surface & Supply Chain Intelligence Platform

Built for the **AU Small Finance Bank Hackathon (Use Case 4)**.

Drishti continuously discovers, attributes, classifies, monitors, and risk-prioritises an organisation's external attack surface and third-party supply chain—answering **what is exposed, what we depend on, what is vulnerable, what changed, and where the greatest risk sits.**

## Key Capabilities (P0 + P1 Complete)

### Security & Safety Foundations (P0)
- **Signed Scope Manifest & Scoped Network Transport**: Every collector and optional LLM call routes through `ScopeGuard` (`HMAC-SHA256` signed `scope.yaml`) and `core/scoped_http.py` (URL-derived `Host` header, CRLF rejection, single-resolution DNS pinning, peer IP verification, redirect denial, TLS verification, and response size caps).
- **Tamper-Evident Audit Chain & SQLite Reliability**: SHA-256 hash-chained `audit_log` (`verify_audit_chain()`), SQLite WAL mode with `PRAGMA foreign_keys=ON` and `busy_timeout=30000`, Docker named-volume persistence (`drishti_db`), startup interrupted-scan recovery (`core/recovery.py`), and transactional, checksum-verified database migrations (`core/migrations.py`, `db-migrate`).
- **Backport-Aware CVE Judge**: Parses distro package revisions (e.g., `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`), checks Ubuntu Security Tracker data, and suppresses patched backports (`Not applicable`) while retaining true CISA KEV / high-EPSS vulnerabilities.
- **Drishti Bench**: Evaluates `M1–M13` against `lab/ground_truth.yaml` with grouped cross-validation and calibration reporting. Fold assignment is owned by Drishti (`deterministic_stratified_group_folds`, version-independent stratified group k-fold with whole-group isolation), so benchmark metrics are identical across supported scikit-learn versions. Current target status is reported honestly in `reports/DRISHTI_FINAL_RELEASE_VERIFICATION.md` (M2 F1 passes; M11 ECE threshold is not met on the corrected grouped split).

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
- **Local Development Default vs. Exposure**: Authentication/RBAC is implemented on every non-health API route (`require_role` with `viewer`, `analyst`, `lead_analyst`, `admin` API keys) but is **disabled by default only in the explicit local-development configuration** (`DRISHTI_ENV=local_dev` and no `DRISHTI_API_KEYS` configured); the server logs a warning in that mode. Setting a non-local `DRISHTI_ENV`, a non-localhost CORS origin/TrustedHost, or configuring `DRISHTI_API_KEYS` enables authentication; remote modes **fail closed (HTTP 503)** when no keys are configured. CORS is **not** wildcard: only configured origins (default `http://localhost:5173`, `http://127.0.0.1:5173`; any `*` entry is filtered out) are allowed, and `TrustedHostMiddleware` restricts hosts (default `localhost`, `127.0.0.1`, `drishti-api`, `testserver`). Do **not** describe the default local-development configuration as production-secure or expose port `8000` beyond localhost without setting `DRISHTI_ENV`, `DRISHTI_CORS_ORIGINS`, `DRISHTI_TRUSTED_HOSTS`, hashed `DRISHTI_API_KEYS`, and a TLS-terminating reverse proxy. See `reports/DRISHTI_FINAL_RELEASE_VERIFICATION.md` for the full security audit.

## Quickstart (16 GB Laptop / Docker Compose)

### 1. Configure Secret, Scope & Lab Certificates
```bash
# Minimal local-dev .env (see .env.example for all options; never commit .env)
printf 'SCOPE_SECRET=%s\nLLM_PROVIDER=none\n' "$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" > .env
cp scope.lab.example.yaml scope.yaml
bash lab/nginx/generate_certs.sh
docker compose up -d --build
docker compose exec drishti-api python -m drishti.cli scope-sign
```

> `.env` is consumed by Docker Compose (`env_file`). The server does not load `.env` by itself; for host-mode runs export variables explicitly and do **not** export the container DB path `DRISHTI_DB_URL=sqlite:////data/drishti.db`.
>
> **Before exposing beyond localhost:** set `DRISHTI_ENV` to a non-local value, set `DRISHTI_CORS_ORIGINS` and `DRISHTI_TRUSTED_HOSTS` to your real origins/hosts, configure hashed `DRISHTI_API_KEYS` (format in `.env.example`), keep `DRISHTI_TI_LIVE_ENABLED=false` unless live feeds are approved for your environment, and terminate TLS in front of the API. Remote modes fail closed (503) when no API keys are configured.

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
# Backend (install pinned deps first: pip install -r backend/requirements.txt)
cd backend && PYTHONPATH=. python -m pytest tests -v

# Compile check (from repo root)
python -m compileall -q backend/drishti

# Frontend
cd frontend && npm test && npm run build && npm audit

# 100% offline repeatable demo (disposable data/demo_run/ created and removed)
cd .. && PYTHONPATH=backend python scripts/run_offline_demo.py
```

**Current verification status (2026-12-20):** backend **168 passed, 1 failed** — the single failure is the intentionally preserved PRD M11 acceptance assertion `test_balanced_attribution_meets_lab_cv_targets` (requires `ECE <= 0.10`, measured `0.1512` on the corrected, properly stratified grouped CV protocol); all other backend tests pass. Frontend: **12 files / 17 tests passed**, clean production build, `npm audit` 0 vulnerabilities. See `reports/DRISHTI_FINAL_RELEASE_VERIFICATION.md` for exact commands, versions, and evidence.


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
- **One-Command Repeatable Offline Demo:** Run `PYTHONPATH=backend python scripts/run_offline_demo.py` or follow `reports/DRISHTI_MASTER_DEMO_GUIDE.md` and `reports/DRISHTI_MASTER_DEMO_SCRIPT.md`. The runner uses only a disposable `data/demo_run/` database, keeps `DRISHTI_TI_LIVE_ENABLED=false`, uses the local in-app test receiver, and removes `data/demo_run/` on exit without touching `data/drishti.db` or other persistent data.

---

## Security, Configuration & Release Evidence

- **Authentication & RBAC:** API-key principals (`viewer`, `analyst`, `lead_analyst`, `admin`) enforced via `require_role(...)` on all 71 routes except `/health`, `/health/live`, `/health/ready`. Disabled by default only in `local_dev`; non-local deployment modes and non-localhost CORS/TrustedHost settings force authentication and fail closed (503) if `DRISHTI_API_KEYS` is empty.
- **CORS & TrustedHost:** strict allowlists (`DRISHTI_CORS_ORIGINS`, `DRISHTI_TRUSTED_HOSTS`); wildcard `*` origins are filtered out. Default local origins are `http://localhost:5173` and `http://127.0.0.1:5173`.
- **Network & SSRF controls:** signed scope manifests (`SCOPE_SECRET`), `ScopeGuard` checks before any socket, single-resolution DNS pinning with peer-IP verification, redirect denial, TLS verification, response-size caps, live threat-intel feeds disabled by default (`DRISHTI_TI_LIVE_ENABLED=false`).
- **Upload & input limits:** SBOM ingest is capped at 500 components and 2,000,000 serialized payload bytes (HTTP 413 request guard above 2,500,000 bytes; HTTP 422 for parser rejection); defect-free parsing rejects malformed SBOMs; IOC values are strictly type-validated (defanged feed values such as `hxxps://host[.]tld` are refanged before validation).
- **Integrations:** SIEM/SOAR/ITSM connectors restrict target URLs to `https://` or `local://`; only the built-in local test receiver (`local://drishti/integrations/test-receiver`) delivers locally. External SIEM/SOAR/ITSM delivery is unconfigured/deferred.
- **Release evidence:** `reports/DRISHTI_FINAL_RELEASE_VERIFICATION.md` (verification, corrections, executed vs. non-executed checks), `reports/DRISHTI_FINAL_KNOWN_LIMITATIONS.md` (honest limitation taxonomy), `reports/DRISHTI_FINAL_FILE_MANIFEST.md` (archive manifest comparison).

## Known Limitations & Non-Claims (summary)

1. **Not production-certified.** Drishti is an advanced hackathon prototype for single-node, offline-first evaluation; do not describe it as production- or enterprise-ready.
2. **Attribution benchmark M11 target is currently unmet.** On the corrected deterministic grouped CV protocol, M2 F1 = 0.9381 (≥ 0.90, pass) but M11 ECE = 0.1512 (> 0.10, fail). The threshold and test assertion were preserved unchanged; the previous 0.9286/0.0961 pair was an artifact of a scikit-learn < 1.8 `StratifiedGroupKFold` shuffle bug that has been removed. The benchmark is a synthetic 110-row / 15-group demonstration, not a production calibration estimate.
3. **Single-node SQLite coordination.** `ScanLease`/`SchedulerLease` work across local processes only; distributed multi-host locking is deferred.
4. **Offline/synthetic by default.** Live threat feeds (`cisa_kev_live`, `threatfox_public`) are disabled and untested against real providers; demo/fixture data is synthetic.
5. **External SIEM/SOAR/ITSM delivery is unconfigured/deferred.** Only the local test receiver delivers and is verified.
6. **Cooperative cancellation** is checked between pipeline stages, not inside in-flight collector calls.
7. **Real-browser manual UI walkthrough was not performed** in the final verification; frontend evidence is Vitest tests, production build, and API/static checks.
8. **Docker live verification** is limited to non-destructive local checks against the preserved `drishti_drishti_db` named volume; no destructive volume reset was performed.

Full detail: `reports/DRISHTI_FINAL_KNOWN_LIMITATIONS.md`.

---

## Enterprise UX/UI Transformation, Transparent Scan Progress & Guided Input Workflows (v1.4)

Drishti's frontend has been redesigned into a calm, accessible **Tactical Obsidian & Warm Porcelain** enterprise security operations console (`#090D16` collapsible navigation + `#F2F4F8` neutral light workspace + `#FFFFFF` structured cards) organized into **9 conceptual navigation groups**:

1. **Guided `Create New Scan` Onboarding (`frontend/src/pages/CreateScanPage.tsx`):**
   - **External Attack Surface Scan (4-step wizard):** Organisation & root domain validation → Scan Mode comparison (`Passive Live` passive-only sources vs. `Demo Lab`) → Cryptographic Signed Scope verification (`GET /scope/status`, `POST /scope/validate` using backend `ScopeGuard` HMAC-SHA256 — never a self-attestation checkbox) → Review & `Start Authorised Scan`.
   - **Software Supply Chain Analysis / SBOM:** Dedicated CycloneDX 1.4/1.5 JSON & SPDX 2.3 JSON drag-and-drop uploader (backend-enforced `2 MB` / `500 components` cap), validation feedback, and SBOM history.
   - **Explore Demo Lab:** Self-contained launchpad for the synthetic `demobank.test` estate (zero external keys required).
2. **Transparent 14-Stage Step-by-Step Scan Progress (`ScanProgressPanel.tsx`, `GET /scans/{scan_id}/progress`):**
   - Exposes the exact **14 real backend stages** from `stages/orchestrator.py` (persisted cleanly in `Scan.stats["progress"]` with zero DB schema/migration changes), real output counts, elapsed duration, honest stale-update warning (`>30s` without heartbeat), cooperative cancellation confirmation (`Cancelling` → worker-confirmed `Cancelled`), persistent navigation banner, and a **12-Section Input-to-Results Report** (`ScanResultsPage.tsx`).
3. **RBAC-Aware Authentication & Identity (`AuthScreen.tsx`, `GET /auth/me`):**
   - Matches Drishti's real Bearer / API-Key 4-tier RBAC backend (`viewer`, `analyst`, `lead_analyst`, `admin`) across all 8 auth states (`unauthenticated`, `authenticating`, `authenticated`, `session_expired`, `invalid_credentials`, `access_denied`, `auth_service_unavailable`, `logging_out`), while clearly labelling unauthenticated local-development mode.
