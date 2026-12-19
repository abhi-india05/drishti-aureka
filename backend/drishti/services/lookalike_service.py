"""Lookalike-domain watch persistence, analyst review & DNS hygiene service (Work Package G)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from fastapi import HTTPException
from sqlalchemy.orm import Session

from drishti.core.audit_helper import append_audit_event
from drishti.core.models import Asset, Finding, LookalikeDomain
from drishti.engines.lookalike import detect_lookalike_domains, load_offline_lookalike_records

REVIEW_STATUSES = {"unreviewed", "benign", "confirmed_threat", "monitoring"}


def serialize_lookalike(row: LookalikeDomain) -> dict:
    ev = row.evidence or {}
    score = round(float(row.confidence or 0.0), 3)
    return {
        "id": row.id,
        "base_domain": row.base_domain,
        "candidate_fqdn": row.candidate_fqdn,
        "normalized_unicode": ev.get("normalized_unicode") or row.candidate_fqdn,
        "is_idn": bool(ev.get("is_idn", False)),
        "permutation_type": row.permutation_type,
        "similarity_score": round(float(row.similarity_score or 0.0), 4),
        "source": row.source,
        "detection_mode": ev.get("detection_mode") or "offline_fixture",
        "ct_observed": bool(row.ct_observed),
        "dns_resolved_ip": row.dns_resolved_ip,
        "evidence": ev,
        "confidence": score,
        "heuristic_score": score,
        "score_type": ev.get("score_type") or "uncalibrated_heuristic",
        "heuristic_breakdown": ev.get("heuristic_breakdown") or {},
        "status": row.status,
        "analyst_note": row.analyst_note or "",
        "reviewed_by": row.reviewed_by,
        "reviewed_at": row.reviewed_at.isoformat() if row.reviewed_at else None,
        "first_seen_scan": row.first_seen_scan,
        "last_seen_scan": row.last_seen_scan,
        "audit_log_id": row.audit_log_id,
    }


def sync_lookalike_domains_for_scan(
    db: Session,
    *,
    scan_id: int,
    authorized_domains: list[str],
    cache_dir: Path,
) -> int:
    """Runs offline lookalike detection against cached CT/DNS fixtures and persists new/updated candidates."""
    offline_recs = load_offline_lookalike_records(cache_dir)
    if not offline_recs or not authorized_domains:
        return 0

    matches = detect_lookalike_domains(authorized_domains, authorized_domains, offline_recs)
    count = 0
    for m in matches:
        existing = db.query(LookalikeDomain).filter_by(candidate_fqdn=m["candidate_fqdn"]).first()
        if existing is None:
            existing = LookalikeDomain(
                base_domain=m["base_domain"],
                candidate_fqdn=m["candidate_fqdn"],
                permutation_type=m["permutation_type"],
                similarity_score=m["similarity_score"],
                source=m["source"],
                ct_observed=m["ct_observed"],
                dns_resolved_ip=m["dns_resolved_ip"],
                evidence=m["evidence"],
                confidence=m["confidence"],
                status="unreviewed",
                first_seen_scan=scan_id,
                last_seen_scan=scan_id,
            )
            db.add(existing)
        else:
            existing.similarity_score = m["similarity_score"]
            existing.ct_observed = m["ct_observed"]
            existing.dns_resolved_ip = m["dns_resolved_ip"]
            existing.evidence = m["evidence"]
            existing.confidence = m["confidence"]
            existing.last_seen_scan = scan_id
        count += 1
    db.commit()
    return count


def list_lookalikes_payload(
    db: Session,
    *,
    status: str | None = None,
    min_similarity: float | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict:
    q = db.query(LookalikeDomain)
    if status:
        q = q.filter(LookalikeDomain.status == status.strip().lower())
    if min_similarity is not None:
        q = q.filter(LookalikeDomain.similarity_score >= float(min_similarity))
    total = q.count()
    rows = (
        q.order_by(LookalikeDomain.confidence.desc(), LookalikeDomain.similarity_score.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [serialize_lookalike(r) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "safety_note": "Generated strictly from offline/cached CT and DNS fixtures. Drishti never registers domains or probes unauthorized third-party infrastructure.",
    }


def review_lookalike_domain(
    db: Session,
    lookalike_id: int,
    *,
    status: str,
    note: str = "",
    actor: str = "analyst",
) -> dict:
    st = status.strip().lower()
    if st not in REVIEW_STATUSES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid lookalike status '{status}'. Allowed: {', '.join(sorted(REVIEW_STATUSES))}.",
        )
    row = db.get(LookalikeDomain, lookalike_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Lookalike #{lookalike_id} not found.")

    prev = row.status
    audit_entry = append_audit_event(
        db,
        action="lookalike_reviewed",
        target=row.candidate_fqdn,
        technique="analyst_decision",
        allowed=True,
        reason=f"actor={actor}; {prev}->{st}" + (f"; note={note.strip()[:80]}" if note.strip() else ""),
        commit=False,
    )
    row.status = st
    row.analyst_note = note.strip()[:500]
    row.reviewed_by = actor
    row.reviewed_at = datetime.now(timezone.utc)
    row.audit_log_id = audit_entry.id
    db.commit()
    db.refresh(row)
    return serialize_lookalike(row)


def get_dns_hygiene_payload(db: Session) -> dict:
    """Unified DNS Hygiene view combining lookalike domains with dangling CNAME & permissive SPF findings."""
    asset_map = {a.id: a.fqdn for a in db.query(Asset).all()}
    dns_findings = (
        db.query(Finding)
        .filter(Finding.kind.in_(["dangling_cname", "permissive_spf"]), Finding.status == "active")
        .order_by(Finding.risk_score.desc(), Finding.id.asc())
        .all()
    )
    lookalikes = list_lookalikes_payload(db, limit=100, offset=0)
    return {
        "dangling_dns_and_spf": [
            {
                "finding_id": f.id,
                "kind": f.kind,
                "asset": asset_map.get(f.asset_id, ""),
                "title": f.title,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "confidence": f.confidence,
                "remediation_action": f.remediation_action,
            }
            for f in dns_findings
        ],
        "lookalikes": lookalikes["items"],
        "lookalike_total": lookalikes["total"],
        "safety_note": lookalikes["safety_note"],
    }
