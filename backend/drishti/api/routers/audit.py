import hashlib
import hmac
from datetime import datetime, timezone
import yaml
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.api.schemas import ScopeValidateRequest
from drishti.core.config import Settings
from drishti.core.models import AuditLog
from drishti.core.scope_guard import canonical_manifest_bytes, verify_audit_chain

router = APIRouter(tags=["audit"])


def _evaluate_scope_manifest(
    manifest_text: str | None,
    *,
    cfg: Settings,
    root_domain: str | None = None,
    mode: str | None = None,
) -> dict:
    """Cryptographically validates a scope manifest using ScopeGuard rules without exposing secrets/signatures."""
    raw_text = manifest_text
    source_label = "submitted_manifest"
    if raw_text is None:
        source_label = "configured_scope_file"
        if not cfg.scope_file.exists():
            return {
                "valid": False,
                "status": "missing_manifest",
                "source": source_label,
                "error": "No scope.yaml manifest is configured on the server.",
                "org": "",
                "domains": [],
                "cidrs": [],
                "techniques": [],
                "valid_from": None,
                "valid_to": None,
                "signature_present": False,
            }
        raw_text = cfg.scope_file.read_text(encoding="utf-8")

    try:
        data = yaml.safe_load(raw_text)
    except Exception:
        return {
            "valid": False,
            "status": "malformed_yaml",
            "source": source_label,
            "error": "Scope manifest is not valid YAML.",
            "org": "",
            "domains": [],
            "cidrs": [],
            "techniques": [],
            "valid_from": None,
            "valid_to": None,
            "signature_present": False,
        }

    if not isinstance(data, dict):
        return {
            "valid": False,
            "status": "malformed_yaml",
            "source": source_label,
            "error": "Scope manifest root must be a YAML mapping.",
            "org": "",
            "domains": [],
            "cidrs": [],
            "techniques": [],
            "valid_from": None,
            "valid_to": None,
            "signature_present": False,
        }

    org = str(data.get("org") or "")
    domains = [str(d).strip().lower().lstrip(".") for d in (data.get("domains") or []) if d]
    cidrs = [str(c).strip() for c in (data.get("cidrs") or []) if c]
    techniques = [str(t).strip() for t in (data.get("techniques") or []) if t]
    vf_raw = str(data.get("valid_from") or "")
    vt_raw = str(data.get("valid_to") or "")
    sig = str(data.get("signature") or "").strip()

    base = {
        "source": source_label,
        "org": org,
        "domains": domains,
        "cidrs": cidrs,
        "techniques": techniques,
        "valid_from": vf_raw or None,
        "valid_to": vt_raw or None,
        "signature_present": bool(sig),
    }

    if not cfg.scope_secret or len(cfg.scope_secret.encode("utf-8")) < 32:
        return {**base, "valid": False, "status": "secret_unconfigured", "error": "Server SCOPE_SECRET is missing or shorter than 32 bytes."}
    if not sig:
        return {**base, "valid": False, "status": "unsigned", "error": "Scope manifest is unsigned. Sign with 'python -m drishti.cli scope-sign'."}

    expected = hmac.new(cfg.scope_secret.encode(), canonical_manifest_bytes(data), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return {**base, "valid": False, "status": "invalid_signature", "error": "HMAC-SHA256 signature verification failed. Manifest may have been modified or signed with a different key."}

    try:
        vf = datetime.fromisoformat(vf_raw.replace("Z", "+00:00"))
        vt = datetime.fromisoformat(vt_raw.replace("Z", "+00:00"))
    except ValueError:
        return {**base, "valid": False, "status": "invalid_dates", "error": "Scope manifest has invalid ISO-8601 validity timestamps."}

    now = datetime.now(timezone.utc)
    if not (vf <= now <= vt):
        return {**base, "valid": False, "status": "expired", "error": f"Scope manifest validity window ({vf_raw} to {vt_raw}) is expired or not yet active."}

    if root_domain:
        dom = root_domain.strip().lower().rstrip(".")
        if not any(dom == d or dom.endswith(f".{d}") for d in domains):
            return {**base, "valid": False, "status": "domain_mismatch", "error": f"Target domain '{dom}' is not authorised by this signed scope ({', '.join(domains)})."}

    if mode == "lab" and "active_lab" not in techniques:
        return {**base, "valid": False, "status": "technique_denied", "error": "Mode 'lab' requires 'active_lab' in permitted techniques."}
    if mode in ("passive_live", "fixture") and "passive" not in techniques:
        return {**base, "valid": False, "status": "technique_denied", "error": f"Mode '{mode}' requires 'passive' in permitted techniques."}

    return {**base, "valid": True, "status": "verified", "error": None}


@router.get("/scope/status")
def get_scope_status(
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return _evaluate_scope_manifest(None, cfg=cfg)


@router.post("/scope/validate")
def post_scope_validate(
    req: ScopeValidateRequest,
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("analyst"),
):
    return _evaluate_scope_manifest(req.manifest_yaml, cfg=cfg, root_domain=req.root_domain, mode=req.mode)


@router.get("/audit")
def get_audit(
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("admin"),
):
    chain = verify_audit_chain(db)
    logs = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(100).all()
    sanitized_manifest = ""
    if cfg.scope_file.exists():
        try:
            data = yaml.safe_load(cfg.scope_file.read_text(encoding="utf-8")) or {}
            if "signature" in data and data["signature"]:
                data["signature"] = "<hmac-sha256-verified>"
            sanitized_manifest = yaml.safe_dump(data, sort_keys=False)
        except Exception:
            sanitized_manifest = ""
    return {
        "scope_manifest": sanitized_manifest,
        "audit_chain": chain,
        "logs": [
            {
                "id": r.id, "ts": r.ts.isoformat(), "action": r.action,
                "target": r.target, "technique": r.technique, "allowed": r.allowed,
                "reason": r.reason, "hash": r.row_hash[:16],
            }
            for r in logs
        ],
    }
