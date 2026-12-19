from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.core.config import Settings
from drishti.bench.evaluate import run_benchmark

router = APIRouter(tags=["benchmarks"])


@router.get("/bench")
def get_benchmarks(
    db: Session = Depends(get_db),
    cfg: Settings = Depends(get_request_settings),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return run_benchmark(db, cfg.lab_dir)
