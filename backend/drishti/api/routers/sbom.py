"""SBOM & Software Supply-Chain Composition API Router (Phase 3 + v1.4 upload size guard)."""

import json
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from drishti.api.auth import AuthenticatedPrincipal, require_role
from drishti.api.dependencies import get_db, get_request_settings
from drishti.api.schemas import SbomIngestRequest
from drishti.core.config import Settings
from drishti.services.sbom_service import get_component_blast_radius, ingest_demo_sbom_fixture, ingest_sbom_document, list_sbom_overview

router = APIRouter(tags=["sbom"])

MAX_SBOM_PAYLOAD_BYTES = 2_000_000


@router.get("/sbom")
def get_sbom_overview(db: Session = Depends(get_db), _principal: AuthenticatedPrincipal = require_role("viewer")):
    return list_sbom_overview(db)


@router.post("/sbom/ingest", status_code=201)
def post_sbom_ingest(req: SbomIngestRequest, db: Session = Depends(get_db), cfg: Settings = Depends(get_request_settings), principal: AuthenticatedPrincipal = require_role("analyst")):
    raw_size = len(json.dumps(req.payload).encode("utf-8"))
    if raw_size > MAX_SBOM_PAYLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"SBOM payload exceeds maximum supported size ({MAX_SBOM_PAYLOAD_BYTES // 1_000_000} MB).",
        )
    return ingest_sbom_document(db, req.payload, settings=cfg, asset_id=req.asset_id, third_party_id=req.third_party_id, name_override=req.name_override, actor=principal.principal)


@router.post("/sbom/ingest-demo", status_code=201)
def post_sbom_ingest_demo(db: Session = Depends(get_db), cfg: Settings = Depends(get_request_settings), principal: AuthenticatedPrincipal = require_role("analyst")):
    return ingest_demo_sbom_fixture(db, settings=cfg, actor=principal.principal)


@router.get("/sbom/blast-radius/{component_id}")
def get_sbom_blast_radius(component_id: int, db: Session = Depends(get_db), _principal: AuthenticatedPrincipal = require_role("viewer")):
    return get_component_blast_radius(db, component_id)
