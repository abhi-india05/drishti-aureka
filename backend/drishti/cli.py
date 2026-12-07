import json
import typer
from drishti.bench.evaluate import run_benchmark
from drishti.core.config import get_settings
from drishti.core.db import get_session_factory
from drishti.core.scope_guard import sign_manifest, verify_audit_chain
from drishti.stages.orchestrator import run_full_scan

app = typer.Typer(help="Drishti EASM & Supply Chain Intelligence CLI")


@app.command("scope-sign")
def cmd_scope_sign():
    cfg = get_settings()
    sig = sign_manifest(cfg.scope_file, cfg.scope_secret)
    typer.echo(f"Signed {cfg.scope_file} with HMAC-SHA256: {sig[:16]}...")


@app.command("scan")
def cmd_scan(mode: str = typer.Option("lab", help="Scan mode: lab | passive_live | fixture")):
    SessionLocal = get_session_factory()
    with SessionLocal() as db:
        scan = run_full_scan(db, mode=mode)
        typer.echo(json.dumps({"scan_id": scan.id, "status": scan.status, "stats": scan.stats}, indent=2))


@app.command("bench")
def cmd_bench():
    cfg = get_settings()
    SessionLocal = get_session_factory()
    with SessionLocal() as db:
        report = run_benchmark(db, cfg.lab_dir)
        typer.echo(json.dumps(report, indent=2))


@app.command("audit-verify")
def cmd_audit_verify():
    SessionLocal = get_session_factory()
    with SessionLocal() as db:
        res = verify_audit_chain(db)
        typer.echo(json.dumps(res, indent=2))


if __name__ == "__main__":
    app()
