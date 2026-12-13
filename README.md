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
