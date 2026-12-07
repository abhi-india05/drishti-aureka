from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sqlalchemy.orm import Session


def noisy_or_fuse(weights_by_family: dict[str, list[float]]) -> float:
    """Independent evidence fusion using Noisy-OR: c = 1 - prod(1 - max(family_w)).
    Grouping by method family prevents correlated signals from double-counting.
    """
    prod = 1.0
    for family_weights in weights_by_family.values():
        if not family_weights:
            continue
        w = max(0.0, min(0.99, max(family_weights)))
        prod *= (1.0 - w)
    return round(1.0 - prod, 4)


def add_evidence(
    db: "Session",
    scan_id: int,
    subject_type: str,
    subject_id: int,
    source: str,
    method: str,
    raw: dict,
    weight: float = 0.85,
):
    from drishti.core.models import Evidence
    ev = Evidence(
        scan_id=scan_id,
        subject_type=subject_type,
        subject_id=subject_id,
        source=source,
        method=method,
        raw=raw,
        weight=max(0.05, min(0.99, weight)),
    )
    db.add(ev)
    return ev
