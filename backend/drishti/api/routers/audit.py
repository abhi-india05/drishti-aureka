import yaml
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.core.config import Settings
from drishti.core.models import AuditLog
from drishti.core.scope_guard import verify_audit_chain

router = APIRouter(tags=["audit"])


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
