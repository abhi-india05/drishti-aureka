# Drishti — AI-Powered External Attack Surface & Supply Chain Intelligence Platform

Built for the **AU Small Finance Bank Hackathon (Use Case 4)**.

Drishti continuously discovers, attributes, classifies, monitors, and risk-prioritises an organisation's internet-facing ecosystem—answering: **what is exposed, what we depend on, what is vulnerable, what changed, and where the greatest risk sits.**

## Key Architectural Highlights
- **Strictly Authorised & Audited**: Every collector passes an HMAC-SHA256 signed `scope.yaml` guard (`ScopeGuard.require()`) and writes to a tamper-evident SHA-256 hash-chained `AuditLog`.
- **Deterministic Core, LLM at the Edges**: Detection, CPE normalisation, Ubuntu backport version checks, CVE verdicts, and risk scoring are deterministic, explainable Python code; optional LLMs (Ollama / Groq / Gemini OpenAI-compatible) enrich rationales and narratives with SQLite caching and zero-latency offline fallbacks.
- **Ubuntu OpenSSH Backport-Aware CVE Funnel**: Parses `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`, checks Ubuntu Security Tracker data, and suppresses false positives (`Not applicable`) while retaining 100% of truly exploitable CISA KEV vulnerabilities.
- **Explainable ML Shadow-Asset Attribution**: Logistic Regression trained on synthetic lab candidates + decoys (with feature dropout & TF-IDF similarity) surfaces shadow assets with exact per-feature contributions (`coef_i * x_i`) and analyst Confirm/Reject feedback.
- **Supply Chain Attack Paths & Vendor Blast Radius**: Maps third-party scripts (including missing SRI), CSP, CNAME/dangling DNS, MX, and SPF records into a NetworkX/Cytoscape attack surface graph tracing `Vendor -> Asset -> Banking Journey`.
- **Drishti Bench**: Evaluates `M1–M13` against `lab/ground_truth.yaml`; product and version accuracy are separate, change-feed coverage is measured, and scan-time results are only applicable to real lab scans. Attribution ECE is reported separately; CVE-verdict calibration remains a known gap.

## Quickstart (Docker 5-Container Lab + React Dashboard)

### 1. Boot the Self-Hosted Demo Bank Lab & API
```bash
# Create a unique per-installation signing secret (do not commit .env).
printf 'SCOPE_SECRET=%s\nLLM_PROVIDER=none\n' "$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" > .env
docker compose up -d --build
# Sign the scope manifest using that secret before the first scan.
docker compose exec drishti-api python -m drishti.cli scope-sign
```
The self-hosted lab (`demobank.test` on isolated bridge `172.28.0.0/24`) boots `coredns`, `edge-nginx`, `legacy-apache` (`httpd:2.4.49`), `ssh-ubuntu` (Ubuntu 22.04 OpenSSH), `mock-services` (REST/GraphQL/SOAP/CT/RDAP/CDN), and `drishti-api` on `http://127.0.0.1:8000`.

The Docker deployment stores SQLite in the Docker-managed `drishti_db` volume; reference caches remain in `./data/cache`. To make a consistent online backup, run:
```bash
docker compose exec -T drishti-api python -c "import sqlite3; src=sqlite3.connect('/var/lib/drishti/drishti.db'); dst=sqlite3.connect('/cache/drishti-backup.sqlite3'); src.backup(dst); dst.close(); src.close()"
```
Keep the backup outside the database volume. To restore, stop the API, use a one-off container to restore it through SQLite's backup API, and restart the API:
```bash
docker compose stop drishti-api
docker compose run --rm --no-deps --entrypoint python drishti-api -c "import sqlite3; src=sqlite3.connect('file:/cache/drishti-backup.sqlite3?mode=ro', uri=True); dst=sqlite3.connect('/var/lib/drishti/drishti.db'); src.backup(dst); dst.close(); src.close()"
docker compose up -d drishti-api
```
Do not copy only the main database file from a live WAL database with filesystem tools.

### 2. Run a Scan & Benchmark
```bash
# Run full lab scan
docker compose exec drishti-api python -m drishti.cli scan --mode lab

# Compute Drishti Bench scorecard (M1 - M13)
docker compose exec drishti-api python -m drishti.cli bench

# Verify tamper-evident audit log chain
docker compose exec drishti-api python -m drishti.cli audit-verify
```

### 3. Launch the 5-Screen React Frontend
```bash
cd frontend
npm install
npm run dev
```
Open **http://localhost:5173** in your browser.

### 4. Live Continuous Monitoring Diff Demo (Scan 1 vs Scan 2)
```bash
make diff-demo
```
This adds `uat-forgotten.demobank.test` to CoreDNS, starts the `forgotten-uat` container, rescans, and surfaces the newly exposed non-production asset + risk delta in the Change Feed and Time-Travel selector.

### 5. Passive-Live Mode (Authorised External Domains Only)
To assess a real domain you own or have written authorisation for:
1. Copy `scope.passive.example.yaml` to `scope.yaml` with `techniques: [passive]` only.
2. Sign it: `python -m drishti.cli scope-sign`.
3. Run: `python -m drishti.cli scan --mode passive_live`.

## Running Tests Locally
```bash
cd backend
pip install -r requirements.txt
PYTHONPATH=. pytest -v
```
