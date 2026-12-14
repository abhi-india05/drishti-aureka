from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, resolve_settings
from drishti.bench.evaluate import run_benchmark

router = APIRouter(tags=["benchmarks"])


@router.get("/bench")
def get_benchmarks(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = require_role("viewer"),
):
    return run_benchmark(db, resolve_settings().lab_dir)
