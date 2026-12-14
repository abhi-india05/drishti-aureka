"""Registry of all Drishti FastAPI routers."""

from drishti.api.routers import (
    apis,
    assets,
    attribution_models,
    audit,
    benchmarks,
    board_brief,
    evidence,
    feedback,
    graph,
    health,
    infrastructure,
    overview,
    scans,
    technologies,
    third_parties,
    vulnerabilities,
)

ALL_ROUTERS = (
    health.router,
    scans.router,
    overview.router,
    assets.router,
    infrastructure.router,
    technologies.router,
    feedback.router,
    attribution_models.router,
    apis.router,
    vulnerabilities.router,
    third_parties.router,
    graph.router,
    evidence.router,
    board_brief.router,
    benchmarks.router,
    audit.router,
)

__all__ = ["ALL_ROUTERS"]
