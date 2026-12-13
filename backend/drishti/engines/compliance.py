"""Regulatory lens mapping & summary engine (I-8).

Maps finding categories deterministically to banking regulatory themes
(RBI Cyber Security Framework for Banks, RBI Master Directions on IT Governance,
RBI Master Directions on Outsourcing of IT Services, CERT-In Directions, PCI DSS).

Important accuracy invariant:
* Tags are indicative thematic associations only — never legal advice,
  compliance certification, or unsupported clause/circular claims.
* Unknown finding categories remain unmapped ([]).
* Does not alter risk scores.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
import yaml

REGULATORY_DISCLAIMER = (
    "Regulatory mappings are indicative thematic associations, not legal advice, "
    "compliance certification, or a determination of regulatory compliance. "
    "Verify applicable requirements against authoritative source documents."
)

# Strip any unverified clause/requirement/year numbers if normalizing legacy P0 string tags
_LEGACY_CLAUSE_RE = re.compile(r"\b(?:Req\.?|Requirement|Clause|Section|Sec\.?)\s*[0-9]+(?:\.[0-9]+)*\b", re.I)
_LEGACY_VERSION_RE = re.compile(r"\bv[0-9]+(?:\.[0-9]+)*\b", re.I)


def load_compliance_config(cache_dir: Path) -> dict:
    path = cache_dir / "compliance.yaml"
    if not path.exists():
        return {"version": "unconfigured", "disclaimer": REGULATORY_DISCLAIMER, "mappings": {}}
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {
        "version": str(raw.get("version") or "1.0.0"),
        "disclaimer": str(raw.get("disclaimer") or REGULATORY_DISCLAIMER),
        "mappings": dict(raw.get("mappings") or {}),
    }


def _normalize_legacy_string_tag(raw_str: str) -> dict:
    """Converts a historical P0 flat string tag into a structured thematic entry without unverified clause numbers."""
    text = str(raw_str).strip()
    low = text.lower()
    if "rbi" in low:
        framework = "RBI"
        if "outsourcing" in low:
            document = "RBI Master Directions on Outsourcing of IT Services"
        elif "governance" in low:
            document = "RBI Master Directions on IT Governance"
        else:
            document = "RBI Cyber Security Framework for Banks"
    elif "cert-in" in low or "certin" in low:
        framework = "CERT-In"
        document = "CERT-In Directions"
    elif "pci" in low:
        framework = "PCI DSS"
        document = "PCI DSS"
    else:
        framework = "Security Theme"
        document = "General Security Guidance"

    # Extract parenthesized theme if present, stripping any unverified clause numbers
    m = re.search(r"\(([^)]+)\)", text)
    theme_raw = m.group(1) if m else text
    theme = _LEGACY_CLAUSE_RE.sub("", theme_raw)
    theme = _LEGACY_VERSION_RE.sub("", theme).strip(" -()") or "Security Control Theme"
    return {
        "framework": framework,
        "document": document,
        "theme": theme,
        "reason": f"Historical thematic association recorded for this finding category ({theme}).",
        "config_version": "legacy-p0",
    }


def get_compliance_tags_for_kind(kind: str, cfg: dict) -> list[dict]:
    """Returns deterministic structured regulatory theme entries for a finding kind.
    Unknown kinds return [] (never fabricated).
    """
    k = str(kind or "").strip().lower()
    if not k:
        return []
    entries = (cfg.get("mappings") or {}).get(k)
    if not entries:
        return []
    version = str(cfg.get("version") or "1.0.0")
    out: list[dict] = []
    for item in entries:
        if isinstance(item, dict):
            out.append({
                "framework": str(item.get("framework") or "Security Theme"),
                "document": str(item.get("document") or ""),
                "theme": str(item.get("theme") or ""),
                "reason": str(item.get("reason") or ""),
                "config_version": version,
            })
        elif isinstance(item, str) and item.strip():
            out.append(_normalize_legacy_string_tag(item))
    return out


def normalize_compliance_tags(raw_tags: list | None, *, kind: str | None = None, cfg: dict | None = None) -> list[dict]:
    """Normalizes stored compliance_tags (handling both legacy P0 strings and P1 structured dicts).
    If raw_tags is empty and kind is explicitly mapped in cfg, returns empty unless re-tagged at scan time
    so historical findings are never retroactively altered unless already tagged.
    """
    normalized: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in raw_tags or []:
        if isinstance(entry, dict):
            item = {
                "framework": str(entry.get("framework") or "Security Theme"),
                "document": str(entry.get("document") or ""),
                "theme": str(entry.get("theme") or ""),
                "reason": str(entry.get("reason") or ""),
                "config_version": str(entry.get("config_version") or (cfg.get("version") if cfg else "1.1.0")),
            }
        elif isinstance(entry, str) and entry.strip():
            item = _normalize_legacy_string_tag(entry)
        else:
            continue
        dedup_key = (item["framework"], item["document"], item["theme"])
        if dedup_key not in seen:
            seen.add(dedup_key)
            normalized.append(item)
    return normalized


def summarize_regulatory_themes(findings: list, cfg: dict | None = None) -> dict:
    """Aggregates actionable findings by regulatory framework and theme.
    Produces thematic exposure counts only — never a compliance percentage or pass/fail verdict.
    """
    buckets: dict[tuple[str, str, str], dict] = defaultdict(lambda: {
        "framework": "",
        "document": "",
        "theme": "",
        "finding_count": 0,
        "critical_high_count": 0,
        "asset_ids": set(),
        "reasons": [],
    })
    unmapped_count = 0

    for f in findings:
        if getattr(f, "verdict", "Applicable") not in ("Applicable", "Likely"):
            continue
        tags = normalize_compliance_tags(getattr(f, "compliance_tags", None), cfg=cfg)
        if not tags:
            unmapped_count += 1
            continue
        sev = str(getattr(f, "severity", "") or "")
        asset_id = getattr(f, "asset_id", None)
        for tag in tags:
            key = (tag["framework"], tag["document"], tag["theme"])
            b = buckets[key]
            b["framework"] = tag["framework"]
            b["document"] = tag["document"]
            b["theme"] = tag["theme"]
            b["finding_count"] += 1
            if sev in ("Critical", "High"):
                b["critical_high_count"] += 1
            if asset_id is not None:
                b["asset_ids"].add(asset_id)
            if tag["reason"] and tag["reason"] not in b["reasons"] and len(b["reasons"]) < 2:
                b["reasons"].append(tag["reason"])

    themes = sorted(
        [
            {
                "framework": b["framework"],
                "document": b["document"],
                "theme": b["theme"],
                "finding_count": b["finding_count"],
                "critical_high_count": b["critical_high_count"],
                "affected_assets": len(b["asset_ids"]),
                "reason": b["reasons"][0] if b["reasons"] else "",
            }
            for b in buckets.values()
        ],
        key=lambda x: (-x["critical_high_count"], -x["finding_count"], x["framework"], x["theme"]),
    )

    by_framework: dict[str, dict] = {}
    for t in themes:
        fw = t["framework"]
        if fw not in by_framework:
            by_framework[fw] = {"framework": fw, "theme_count": 0, "finding_associations": 0, "critical_high_associations": 0}
        by_framework[fw]["theme_count"] += 1
        by_framework[fw]["finding_associations"] += t["finding_count"]
        by_framework[fw]["critical_high_associations"] += t["critical_high_count"]

    return {
        "config_version": str((cfg or {}).get("version") or "1.1.0"),
        "disclaimer": str((cfg or {}).get("disclaimer") or REGULATORY_DISCLAIMER),
        "frameworks": sorted(by_framework.values(), key=lambda x: (-x["critical_high_associations"], -x["finding_associations"], x["framework"])),
        "themes": themes,
        "unmapped_actionable_findings": unmapped_count,
    }
