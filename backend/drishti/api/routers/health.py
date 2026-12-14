from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from drishti.api.dependencies import get_db
from drishti.core.migrations import MIGRATIONS

router = APIRouter(tags=["health"])


@router.get("/health")
def health():
    return {"status": "ok", "service": "drishti-api"}


@router.get("/health/live")
def health_live():
    return {"status": "alive", "service": "drishti-api"}


@router.get("/health/ready")
def health_ready(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1")).scalar_one()
        journal_mode = str(db.execute(text("PRAGMA journal_mode")).scalar_one()).lower()
        fk_enabled = int(db.execute(text("PRAGMA foreign_keys")).scalar_one())
        mig_ver = db.execute(text("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")).scalar_one()
        expected_ver = MIGRATIONS[-1].version
        ready = (fk_enabled == 1) and (int(mig_ver) == expected_ver)
        payload = {
            "status": "ready" if ready else "degraded",
            "service": "drishti-api",
            "database": {
                "connected": True,
                "journal_mode": journal_mode,
                "foreign_keys": fk_enabled == 1,
                "schema_version": int(mig_ver),
                "expected_schema_version": expected_ver,
            },
        }
        return JSONResponse(status_code=200 if ready else 503, content=payload)
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"status": "unavailable", "service": "drishti-api", "database": {"connected": False}},
        )
