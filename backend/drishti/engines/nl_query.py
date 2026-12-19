"""Deterministic Constrained Filter Query Engine (v1.1 WP8 / I-9 / TRD §6.12).

Important honesty boundary:
* This module is a deterministic keyword-to-DSL parser with strict schema/operator allowlists,
  NOT an open-ended AI or arbitrary natural-language understanding engine.
* Unsupported, off-topic, ambiguous, or contradictory questions are explicitly rejected with
  HTTP 422 and actionable examples rather than silently guessing.
* Raw SQL is NEVER generated or executed.
"""

from __future__ import annotations

import re
from typing import Any, Literal
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, Field

ALLOWED_OPS = ("eq", "neq", "contains", "gt", "gte", "lt", "lte")

ENTITY_SCHEMA: dict[str, dict[str, str]] = {
    "asset": {
        "fqdn": "str", "ip": "str", "env": "str", "is_shadow": "bool",
        "in_inventory": "bool", "criticality": "int", "attribution_score": "float",
    },
    "finding": {
        "kind": "str", "title": "str", "cve_id": "str", "verdict": "str",
        "severity": "str", "risk_score": "float", "confidence": "float",
        "asset": "str", "osv_id": "str",
    },
    "api": {
        "asset": "str", "env": "str", "api_type": "str", "base_url": "str",
        "auth_type": "str", "documented": "bool", "risk_score": "float", "confidence": "float",
    },
    "technology": {
        "asset": "str", "product": "str", "vendor": "str", "version": "str",
        "upstream_version": "str", "category": "str", "confidence": "float", "fingerprint_method": "str",
    },
    "third_party": {
        "name": "str", "category": "str", "sensitivity": "int", "criticality": "int", "risk_score": "float",
    },
    "change": {
        "entity_type": "str", "entity_key": "str", "event_type": "str", "significance": "str", "risk_delta": "float",
    },
    "lookalike": {
        "base_domain": "str", "candidate_fqdn": "str", "permutation_type": "str",
        "similarity_score": "float", "confidence": "float", "status": "str", "ct_observed": "bool",
    },
    "sbom_component": {
        "name": "str", "version": "str", "ecosystem": "str", "dependency_depth": "str",
        "license_id": "str", "license_policy_risk": "str", "is_typosquat_suspect": "bool",
        "has_vulns": "bool", "risk_score": "float", "asset": "str", "vendor": "str",
    },
    "threat_match": {
        "match_category": "str", "source_name": "str", "disposition": "str",
        "freshness_status": "str", "business_relevance_score": "float",
        "asset": "str", "vendor": "str", "kev_cve_id": "str",
    },
}

_UNSAFE_SQL_RE = re.compile(
    r"(?:;\s*--|--\s*$|/\*|\*/|\b(?:drop\s+table|delete\s+from|insert\s+into|update\s+\w+\s+set|union\s+select|select\s+\*\s+from|alter\s+table|pragma\s+|exec\s*\(|xp_cmdshell)\b)",
    re.IGNORECASE,
)
_COMPARE_SCANS_RE = re.compile(
    r"\b(?:compare|diff|difference|changes\s+between)\b.*?\bscan\s*#?(\d+)\b.*?\b(?:and|vs\.?|to|with)\s*scan\s*#?(\d+)\b",
    re.IGNORECASE,
)
_HISTORICAL_SCAN_RE = re.compile(r"\b(?:in|at|from|for|as\s+of)\s+scan\s*#?(\d+)\b", re.IGNORECASE)


class QueryValidationError(ValueError):
    def __init__(self, message: str, suggestions: list[str] | None = None, *, error_code: str = "invalid_query"):
        super().__init__(message)
        self.suggestions = suggestions or []
        self.error_code = error_code


class QueryFilter(BaseModel):
    field: str = Field(min_length=1, max_length=64)
    op: Literal["eq", "neq", "contains", "gt", "gte", "lt", "lte"] = "eq"
    value: str | int | float | bool


class StructuredQuery(BaseModel):
    query_mode: Literal["filter", "compare"] = "filter"
    entity: Literal["asset", "finding", "api", "technology", "third_party", "change", "lookalike", "sbom_component", "threat_match", "scan_comparison"]
    filters: list[QueryFilter] = Field(default_factory=list, max_length=10)
    sort_by: str | None = None
    sort_dir: Literal["asc", "desc"] = "desc"
    limit: int = Field(default=50, ge=1, le=100)
    target_scan_id: int | None = None
    compare_scan_a: int | None = None
    compare_scan_b: int | None = None


def get_query_schema_description() -> dict:
    return {
        "parser_mode": "deterministic_keyword_dsl",
        "disclaimer": (
            "Queries are compiled by a deterministic keyword-to-filter parser against an explicit "
            "entity/field/operator allowlist. Unsupported or ambiguous questions are rejected rather than guessed."
        ),
        "entities": ENTITY_SCHEMA,
        "operators": list(ALLOWED_OPS),
        "supports_historical_scan": True,
        "supports_scan_comparison": True,
        "examples": [
            "Show shadow assets",
            "Show shadow assets in scan 1",
            "Compare scan 1 and scan 2",
            "Show exposed UAT or non-production assets",
            "Show undocumented APIs with no auth",
            "Show critical findings with risk > 60",
            "Show Apache or jQuery technologies",
            "Show third-party vendors with risk >= 70",
            "Show unreviewed lookalike domains",
            "Show technology version changes",
        ],
    }


def reject_unsafe_input(question: str) -> None:
    if not question or not question.strip():
        raise QueryValidationError("Query question must not be empty.", suggestions=get_query_schema_description()["examples"][:4], error_code="empty_query")
    if len(question) > 400:
        raise QueryValidationError("Query question exceeds 400 characters.", error_code="query_too_long")
    if _UNSAFE_SQL_RE.search(question):
        raise QueryValidationError(
            "Unsafe SQL or command syntax rejected. Drishti exploration only accepts constrained filter questions compiled against an allowlisted schema.",
            suggestions=get_query_schema_description()["examples"][:3],
            error_code="unsafe_query_rejected",
        )


def _validate_filter_combinations(filters: list[QueryFilter]) -> None:
    by_field: dict[str, list[QueryFilter]] = {}
    for flt in filters:
        by_field.setdefault(flt.field, []).append(flt)
    for fld, flts in by_field.items():
        eq_vals = [f.value for f in flts if f.op == "eq"]
        neq_vals = [f.value for f in flts if f.op == "neq"]
        if len(set(str(v).lower() for v in eq_vals)) > 1:
            raise QueryValidationError(
                f"Contradictory equality filters on field '{fld}': {eq_vals}.",
                suggestions=[f"Specify a single value for '{fld}' per query."],
                error_code="contradictory_filters",
            )
        for ev in eq_vals:
            if any(str(ev).lower() == str(nv).lower() for nv in neq_vals):
                raise QueryValidationError(
                    f"Contradictory filters on field '{fld}': cannot require both eq {ev!r} and neq {ev!r}.",
                    error_code="contradictory_filters",
                )
        lowers: list[tuple[float, bool]] = []
        uppers: list[tuple[float, bool]] = []
        for f in flts:
            if isinstance(f.value, (int, float)) and not isinstance(f.value, bool):
                val = float(f.value)
                if f.op == "gt": lowers.append((val, False))
                elif f.op == "gte": lowers.append((val, True))
                elif f.op == "lt": uppers.append((val, False))
                elif f.op == "lte": uppers.append((val, True))
        for lo, lo_inc in lowers:
            for hi, hi_inc in uppers:
                if lo > hi or (lo == hi and not (lo_inc and hi_inc)):
                    raise QueryValidationError(
                        f"Contradictory numeric range on field '{fld}': lower bound {lo} conflicts with upper bound {hi}.",
                        error_code="contradictory_filters",
                    )


def validate_structured_query(query: StructuredQuery) -> StructuredQuery:
    if query.query_mode == "compare":
        if query.entity != "scan_comparison":
            raise QueryValidationError("Comparison mode requires entity='scan_comparison'.")
        if not query.compare_scan_a or not query.compare_scan_b or query.compare_scan_a <= 0 or query.compare_scan_b <= 0:
            raise QueryValidationError(
                "Comparison queries require two positive scan IDs (e.g., 'Compare scan 1 and scan 2').",
                suggestions=["Compare scan 1 and scan 2"],
                error_code="incomplete_comparison",
            )
        return query

    allowed_fields = ENTITY_SCHEMA.get(query.entity)
    if not allowed_fields:
        raise QueryValidationError(f"Unsupported entity '{query.entity}'.", error_code="unsupported_entity")

    for flt in query.filters:
        if flt.field not in allowed_fields:
            raise QueryValidationError(
                f"Field '{flt.field}' is not allowed for entity '{query.entity}'.",
                suggestions=[f"Allowed fields for {query.entity}: {', '.join(sorted(allowed_fields.keys()))}"],
                error_code="disallowed_field",
            )
        ftype = allowed_fields[flt.field]
        if ftype == "bool" and flt.op not in ("eq", "neq"):
            raise QueryValidationError(f"Operator '{flt.op}' is invalid for boolean field '{flt.field}'.", error_code="invalid_operator")
        if ftype == "str" and flt.field not in ("version", "upstream_version") and flt.op in ("gt", "gte", "lt", "lte"):
            raise QueryValidationError(f"Numeric comparison operator '{flt.op}' is not supported on text field '{flt.field}'.", error_code="invalid_operator")

    _validate_filter_combinations(query.filters)

    if query.sort_by is not None and query.sort_by not in allowed_fields:
        raise QueryValidationError(f"Sort field '{query.sort_by}' is not allowed for entity '{query.entity}'.", error_code="disallowed_sort_field")
    return query


def _detect_candidate_entities(low: str) -> list[str]:
    hits: list[str] = []
    if any(k in low for k in ("sbom", "software bill", "dependencies", "dependency", "package", "packages", "transitive", "copyleft")):
        hits.append("sbom_component")
    if any(k in low for k in ("threat match", "threat matches", "threat intel", "threat indicator", "threat indicators", "ioc", "iocs")):
        hits.append("threat_match")
    if any(k in low for k in ("lookalike", "impersonat", "brand domain")) or ("typosquat" in low and "package" not in low and "dependency" not in low):
        hits.append("lookalike")
    if any(k in low for k in ("change", "diff", "upgrade", "downgrade", "what changed")):
        hits.append("change")
    if any(k in low for k in ("vendor", "third-party", "third party", "supply chain", "supplier")):
        hits.append("third_party")
    if any(k in low for k in ("api", "apis", "graphql", "soap", "rest", "endpoint", "undocumented")):
        hits.append("api")
    if any(k in low for k in ("finding", "findings", "cve", "kev", "vuln", "vulnerability", "vulnerabilities", "sri", "dangling", "spf", "backport", "suppressed", "osv")) or (any(k in low for k in ("critical", "high")) and "asset" not in low and "service" not in low):
        hits.append("finding")
    if any(k in low for k in ("technology", "technologies", "library", "libraries", "apache", "nginx", "openssh", "jquery", "lodash", "bootstrap", "angular", "moment", "dompurify", "handlebars")):
        hits.append("technology")
    if any(k in low for k in ("asset", "assets", "shadow", "subdomain", "host", "hosts", "uat", "dev", "qa", "non-prod", "nonprod", "staging")):
        hits.append("asset")

    if "change" in hits and any(e in hits for e in ("technology", "asset", "api", "third_party")):
        if any(k in low for k in ("version change", "what changed", "changes", "diff", "upgrade", "downgrade")):
            return ["change"]
    if "finding" in hits and any(e in hits for e in ("technology", "asset")):
        if not re.search(r"\bassets?\s+and\s+(?:findings?|vulnerabilities)\b", low):
            return ["finding"]
    if "sbom_component" in hits and ("finding" in hits or "third_party" in hits or "asset" in hits):
        return ["sbom_component"]
    if "threat_match" in hits and ("third_party" in hits or "asset" in hits or "finding" in hits):
        return ["threat_match"]
    if "api" in hits and "asset" in hits:
        if not re.search(r"\bassets?\s+and\s+apis?\b", low) and not re.search(r"\bapis?\s+and\s+assets?\b", low):
            return ["api"]
    return hits


def parse_nl_to_structured_query(question: str, *, limit: int = 50) -> StructuredQuery:
    reject_unsafe_input(question)
    low = question.strip().lower()
    capped_limit = max(1, min(100, int(limit)))

    m_cmp = _COMPARE_SCANS_RE.search(low)
    if m_cmp:
        return validate_structured_query(
            StructuredQuery(
                query_mode="compare",
                entity="scan_comparison",
                compare_scan_a=int(m_cmp.group(1)),
                compare_scan_b=int(m_cmp.group(2)),
                limit=capped_limit,
            )
        )
    if re.search(r"\bcompare\b", low):
        raise QueryValidationError(
            "Ambiguous comparison query: specify two scan IDs to compare (for example: 'Compare scan 1 and scan 2').",
            suggestions=["Compare scan 1 and scan 2", "Show technology version changes"],
            error_code="ambiguous_comparison",
        )

    target_scan_id: int | None = None
    m_hist = _HISTORICAL_SCAN_RE.search(low)
    if m_hist:
        target_scan_id = int(m_hist.group(1))

    candidate_entities = _detect_candidate_entities(low)
    if not candidate_entities:
        raise QueryValidationError(
            f"Unsupported question: '{question.strip()}' does not match any supported Drishti entity ({', '.join(sorted(ENTITY_SCHEMA.keys()))}).",
            suggestions=get_query_schema_description()["examples"][:5],
            error_code="unsupported_question",
        )
    if len(candidate_entities) > 1:
        raise QueryValidationError(
            f"Ambiguous question matches multiple entities ({', '.join(candidate_entities)}). Please query one entity type at a time.",
            suggestions=[f"Try narrowing to a single entity: {e}" for e in candidate_entities],
            error_code="ambiguous_question",
        )

    entity = candidate_entities[0]
    default_sort = {
        "asset": "criticality", "finding": "risk_score", "api": "risk_score",
        "technology": "confidence", "third_party": "risk_score", "change": "risk_delta", "lookalike": "confidence",
        "sbom_component": "risk_score", "threat_match": "business_relevance_score",
    }[entity]

    filters: list[QueryFilter] = []
    sort_by: str | None = default_sort
    sort_dir: str = "desc"

    if entity == "asset":
        if "shadow" in low:
            filters.append(QueryFilter(field="is_shadow", op="eq", value=True))
        if "critical" in low or "business-critical" in low:
            filters.append(QueryFilter(field="criticality", op="gte", value=4))
        if "non-prod" in low or "nonprod" in low or "non production" in low:
            filters.append(QueryFilter(field="env", op="neq", value="Production"))
        for env_tok, env_val in (("uat", "UAT"), ("development", "Development"), ("dev", "Development"), ("qa", "QA"), ("production", "Production"), ("prod", "Production")):
            if re.search(rf"\b{env_tok}\b", low) and not (env_tok in ("prod", "production") and ("non-prod" in low or "nonprod" in low or "non production" in low)):
                filters.append(QueryFilter(field="env", op="eq", value=env_val))

    elif entity == "api":
        if re.search(r"\bundocumented\b", low):
            filters.append(QueryFilter(field="documented", op="eq", value=False))
        if re.search(r"\bdocumented\b", low):
            filters.append(QueryFilter(field="documented", op="eq", value=True))
        if "no auth" in low or "unauthenticated" in low or "auth none" in low:
            filters.append(QueryFilter(field="auth_type", op="eq", value="none"))
        if "bearer" in low:
            filters.append(QueryFilter(field="auth_type", op="eq", value="bearer"))
        for atype in ("graphql", "soap", "rest"):
            if re.search(rf"\b{atype}\b", low):
                filters.append(QueryFilter(field="api_type", op="eq", value=atype.upper() if atype != "graphql" else "GraphQL"))
        for env_tok, env_val in (("uat", "UAT"), ("production", "Production"), ("dev", "Development")):
            if re.search(rf"\b{env_tok}\b", low):
                filters.append(QueryFilter(field="env", op="eq", value=env_val))

    elif entity == "technology":
        for prod_kw, prod_val in (("apache", "http_server"), ("http_server", "http_server"), ("nginx", "nginx"), ("openssh", "openssh"), ("ssh", "openssh"), ("jquery", "jquery"), ("lodash", "lodash"), ("bootstrap", "bootstrap"), ("angular", "angular"), ("moment", "moment"), ("dompurify", "dompurify"), ("handlebars", "handlebars")):
            if re.search(rf"\b{prod_kw}\b", low):
                filters.append(QueryFilter(field="product", op="eq", value=prod_val))
        if "js" in low or "javascript" in low or "library" in low or "libraries" in low:
            filters.append(QueryFilter(field="category", op="eq", value="js_library"))
        for m_ver in re.finditer(r"version\s*(<=|>=|<|>|=)\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", low):
            op_map = {"<": "lt", "<=": "lte", ">": "gt", ">=": "gte", "=": "eq"}
            filters.append(QueryFilter(field="upstream_version", op=op_map[m_ver.group(1)], value=m_ver.group(2)))

    elif entity == "finding":
        if "critical" in low and "high" not in low:
            filters.append(QueryFilter(field="severity", op="eq", value="Critical"))
        elif "high" in low and "critical" not in low:
            filters.append(QueryFilter(field="severity", op="eq", value="High"))
        elif "suppressed" in low or "backport" in low:
            filters.append(QueryFilter(field="verdict", op="eq", value="Not applicable"))
        elif "actionable" in low or "applicable" in low:
            filters.append(QueryFilter(field="verdict", op="eq", value="Applicable"))
        for kind_kw, kind_val in (("sri", "missing_sri"), ("dangling", "dangling_cname"), ("spf", "permissive_spf"), ("shadow", "shadow_asset"), ("non-prod", "exposed_nonprod"), ("nonprod", "exposed_nonprod"), ("graphql", "graphql_introspection"), ("js_vuln", "js_vuln"), ("osv", "js_vuln"), ("cve", "cve")):
            if kind_kw in low:
                filters.append(QueryFilter(field="kind", op="eq", value=kind_val))
                break
        m_cve = re.search(r"(cve-\d{4}-\d{4,7})", low)
        if m_cve:
            filters.append(QueryFilter(field="cve_id", op="eq", value=m_cve.group(1).upper()))

    elif entity == "third_party":
        for cat in ("payment", "analytics", "crm", "cdn", "storage", "email"):
            if cat in low:
                filters.append(QueryFilter(field="category", op="contains", value=cat))
                break

    elif entity == "change":
        if "tech" in low or "version" in low:
            filters.append(QueryFilter(field="entity_type", op="eq", value="technology"))
        elif "api" in low:
            filters.append(QueryFilter(field="entity_type", op="eq", value="api"))
        elif "cert" in low:
            filters.append(QueryFilter(field="entity_type", op="eq", value="certificate"))
        elif "asset" in low:
            filters.append(QueryFilter(field="entity_type", op="eq", value="asset"))
        elif "vendor" in low or "dependency" in low:
            filters.append(QueryFilter(field="entity_type", op="eq", value="dependency"))

    elif entity == "sbom_component":
        if any(k in low for k in ("vuln", "vulnerable", "known vulnerabilities")):
            filters.append(QueryFilter(field="has_vulns", op="eq", value=True))
        if "transitive" in low:
            filters.append(QueryFilter(field="dependency_depth", op="eq", value="transitive"))
        elif "direct" in low:
            filters.append(QueryFilter(field="dependency_depth", op="eq", value="direct"))
        if "typosquat" in low:
            filters.append(QueryFilter(field="is_typosquat_suspect", op="eq", value=True))
        if "copyleft" in low:
            filters.append(QueryFilter(field="license_policy_risk", op="eq", value="copyleft_review"))
    elif entity == "threat_match":
        if "kev" in low:
            filters.append(QueryFilter(field="match_category", op="eq", value="cve_kev_match"))
        elif "vendor" in low:
            filters.append(QueryFilter(field="match_category", op="eq", value="vendor_associated_context"))
        if "confirmed" in low:
            filters.append(QueryFilter(field="disposition", op="eq", value="confirmed"))
        elif "unreviewed" in low:
            filters.append(QueryFilter(field="disposition", op="eq", value="unreviewed"))
    elif entity == "lookalike":
        if "unreviewed" in low:
            filters.append(QueryFilter(field="status", op="eq", value="unreviewed"))
        if "confirmed" in low or "threat" in low:
            filters.append(QueryFilter(field="status", op="eq", value="confirmed_threat"))
        if "benign" in low:
            filters.append(QueryFilter(field="status", op="eq", value="benign"))
        if "ct" in low or "certificate" in low:
            filters.append(QueryFilter(field="ct_observed", op="eq", value=True))

    if "risk_score" in ENTITY_SCHEMA[entity]:
        for m_risk in re.finditer(r"risk(?:_score)?\s*(>=|<=|>|<|=)\s*(\d+(?:\.\d+)?)", low):
            op_map = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte", "=": "eq"}
            filters.append(QueryFilter(field="risk_score", op=op_map[m_risk.group(1)], value=float(m_risk.group(2))))

    m_top = re.search(r"\btop\s+(\d{1,2})\b", low)
    if m_top:
        capped_limit = max(1, min(100, int(m_top.group(1))))

    q = StructuredQuery(
        query_mode="filter",
        entity=entity,  # type: ignore[arg-type]
        filters=filters,
        sort_by=sort_by,
        sort_dir=sort_dir,  # type: ignore[arg-type]
        limit=capped_limit,
        target_scan_id=target_scan_id,
    )
    return validate_structured_query(q)


def _compare_value(actual: Any, op: str, expected: Any, field_name: str) -> bool:
    if actual is None:
        return op == "neq"
    if isinstance(expected, bool):
        a_bool = bool(actual)
        return (a_bool == expected) if op == "eq" else (a_bool != expected)
    if field_name in ("version", "upstream_version") and op in ("gt", "gte", "lt", "lte"):
        try:
            av, ev = Version(str(actual)), Version(str(expected))
            if op == "gt": return av > ev
            if op == "gte": return av >= ev
            if op == "lt": return av < ev
            if op == "lte": return av <= ev
        except InvalidVersion:
            return False
    if isinstance(expected, (int, float)):
        try:
            af, ef = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        if op == "eq": return af == ef
        if op == "neq": return af != ef
        if op == "gt": return af > ef
        if op == "gte": return af >= ef
        if op == "lt": return af < ef
        if op == "lte": return af <= ef
        return False

    astr, estr = str(actual).lower(), str(expected).lower()
    if op == "eq": return astr == estr
    if op == "neq": return astr != estr
    if op == "contains": return estr in astr
    return False


def execute_validated_query(query: StructuredQuery, records: list[dict]) -> tuple[list[dict], str]:
    validate_structured_query(query)
    matched = [
        row for row in records
        if all(_compare_value(row.get(f.field), f.op, f.value, f.field) for f in query.filters)
    ]
    if query.sort_by:
        sb = query.sort_by
        matched.sort(
            key=lambda r: (float(r[sb]) if isinstance(r.get(sb), (int, float)) else str(r.get(sb) or "").lower()),
            reverse=(query.sort_dir == "desc"),
        )
    limited = matched[: query.limit]
    if query.filters:
        fdesc = " AND ".join(f"{f.field} {f.op} {f.value!r}" for f in query.filters)
        expl = f"Filtered {query.entity} records where {fdesc} ({len(matched)} matched, returning {len(limited)})."
    else:
        expl = f"Returned {len(limited)} of {len(matched)} {query.entity} records ordered by {query.sort_by or 'default'} ({query.sort_dir})."
    return limited, expl
