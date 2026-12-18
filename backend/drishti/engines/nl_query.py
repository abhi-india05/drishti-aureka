"""Safe Natural-Language Exploration Engine (Work Package F / I-9 / TRD §6.12).

Pipeline:
1. Parse natural-language question into a constrained StructuredQuery IR.
2. Reject raw SQL / injection patterns before compilation.
3. Validate entity, fields, operators, sort keys, and limits against an explicit allowlist.
4. Execute strictly via controlled application-level queries over scan-scoped entities.
5. Return matched items together with the validated IR and human-readable explanation.

LLMs NEVER produce executable SQL or arbitrary backend instructions.
"""

from __future__ import annotations

import re
from typing import Any, Literal
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, Field

ALLOWED_OPS = ("eq", "neq", "contains", "gt", "gte", "lt", "lte")

ENTITY_SCHEMA: dict[str, dict[str, str]] = {
    "asset": {
        "fqdn": "str",
        "ip": "str",
        "env": "str",
        "is_shadow": "bool",
        "in_inventory": "bool",
        "criticality": "int",
        "attribution_score": "float",
    },
    "finding": {
        "kind": "str",
        "title": "str",
        "cve_id": "str",
        "verdict": "str",
        "severity": "str",
        "risk_score": "float",
        "confidence": "float",
        "asset": "str",
        "osv_id": "str",
    },
    "api": {
        "asset": "str",
        "env": "str",
        "api_type": "str",
        "base_url": "str",
        "auth_type": "str",
        "documented": "bool",
        "risk_score": "float",
        "confidence": "float",
    },
    "technology": {
        "asset": "str",
        "product": "str",
        "vendor": "str",
        "version": "str",
        "upstream_version": "str",
        "category": "str",
        "confidence": "float",
        "fingerprint_method": "str",
    },
    "third_party": {
        "name": "str",
        "category": "str",
        "sensitivity": "int",
        "criticality": "int",
        "risk_score": "float",
    },
    "change": {
        "entity_type": "str",
        "entity_key": "str",
        "event_type": "str",
        "significance": "str",
        "risk_delta": "float",
    },
    "lookalike": {
        "base_domain": "str",
        "candidate_fqdn": "str",
        "permutation_type": "str",
        "similarity_score": "float",
        "confidence": "float",
        "status": "str",
        "ct_observed": "bool",
    },
}

_UNSAFE_SQL_RE = re.compile(
    r"(?:;\s*--|--\s*$|/\*|\*/|\b(?:drop\s+table|delete\s+from|insert\s+into|update\s+\w+\s+set|union\s+select|select\s+\*\s+from|alter\s+table|pragma\s+|exec\s*\(|xp_cmdshell)\b)",
    re.IGNORECASE,
)


class QueryValidationError(ValueError):
    def __init__(self, message: str, suggestions: list[str] | None = None):
        super().__init__(message)
        self.suggestions = suggestions or []


class QueryFilter(BaseModel):
    field: str = Field(min_length=1, max_length=64)
    op: Literal["eq", "neq", "contains", "gt", "gte", "lt", "lte"] = "eq"
    value: str | int | float | bool


class StructuredQuery(BaseModel):
    entity: Literal["asset", "finding", "api", "technology", "third_party", "change", "lookalike"]
    filters: list[QueryFilter] = Field(default_factory=list, max_length=10)
    sort_by: str | None = None
    sort_dir: Literal["asc", "desc"] = "desc"
    limit: int = Field(default=50, ge=1, le=100)


def get_query_schema_description() -> dict:
    return {
        "entities": ENTITY_SCHEMA,
        "operators": list(ALLOWED_OPS),
        "examples": [
            "Show shadow assets",
            "Show exposed UAT or non-production assets",
            "Show undocumented APIs with no auth",
            "Show critical or high findings with risk > 60",
            "Show Apache or jQuery technologies",
            "Show third-party vendors with risk >= 70",
            "Show unreviewed lookalike domains",
            "Show technology version changes",
        ],
    }


def reject_unsafe_input(question: str) -> None:
    if not question or not question.strip():
        raise QueryValidationError(
            "Query question must not be empty.",
            suggestions=get_query_schema_description()["examples"][:3],
        )
    if len(question) > 400:
        raise QueryValidationError("Query question exceeds 400 characters.")
    if _UNSAFE_SQL_RE.search(question):
        raise QueryValidationError(
            "Unsafe SQL or command syntax rejected. Drishti natural-language exploration only accepts plain-English filter questions compiled against an allowlisted schema.",
            suggestions=get_query_schema_description()["examples"][:3],
        )


def validate_structured_query(query: StructuredQuery) -> StructuredQuery:
    """Validates every filter field, operator, value type, and sort key against ENTITY_SCHEMA."""
    allowed_fields = ENTITY_SCHEMA.get(query.entity)
    if not allowed_fields:
        raise QueryValidationError(
            f"Unsupported entity '{query.entity}'.",
            suggestions=[f"Supported entities: {', '.join(sorted(ENTITY_SCHEMA.keys()))}"],
        )

    for flt in query.filters:
        if flt.field not in allowed_fields:
            raise QueryValidationError(
                f"Field '{flt.field}' is not allowed for entity '{query.entity}'.",
                suggestions=[f"Allowed fields for {query.entity}: {', '.join(sorted(allowed_fields.keys()))}"],
            )
        ftype = allowed_fields[flt.field]
        if ftype == "bool" and flt.op not in ("eq", "neq"):
            raise QueryValidationError(
                f"Operator '{flt.op}' is invalid for boolean field '{flt.field}'. Use 'eq' or 'neq'."
            )
        if ftype == "str" and flt.field not in ("version", "upstream_version") and flt.op in ("gt", "gte", "lt", "lte"):
            raise QueryValidationError(
                f"Numeric comparison operator '{flt.op}' is not supported on text field '{flt.field}'."
            )

    if query.sort_by is not None and query.sort_by not in allowed_fields:
        raise QueryValidationError(
            f"Sort field '{query.sort_by}' is not allowed for entity '{query.entity}'.",
            suggestions=[f"Allowed sort fields for {query.entity}: {', '.join(sorted(allowed_fields.keys()))}"],
        )
    return query


def parse_nl_to_structured_query(question: str, *, limit: int = 50) -> StructuredQuery:
    """Deterministic offline NL-to-IR parser supporting common banking EASM analyst questions."""
    reject_unsafe_input(question)
    low = question.strip().lower()
    capped_limit = max(1, min(100, int(limit)))

    filters: list[QueryFilter] = []
    entity: str = "finding"
    sort_by: str | None = None
    sort_dir: str = "desc"

    # 1. Detect target entity from keywords
    if any(k in low for k in ("lookalike", "typosquat", "impersonat", "brand domain")):
        entity = "lookalike"
        sort_by = "confidence"
    elif any(k in low for k in ("change", "diff", "upgrade", "downgrade", "what changed")):
        entity = "change"
        sort_by = "risk_delta"
    elif any(k in low for k in ("vendor", "third-party", "third party", "supply chain", "supplier")):
        entity = "third_party"
        sort_by = "risk_score"
    elif any(k in low for k in ("api", "graphql", "soap", "rest", "endpoint", "undocumented")):
        entity = "api"
        sort_by = "risk_score"
    elif any(k in low for k in ("technology", "technologies", "library", "libraries", "apache", "nginx", "openssh", "jquery", "lodash", "version")):
        if any(k in low for k in ("cve", "vuln", "finding", "risk >", "critical", "high")):
            entity = "finding"
            sort_by = "risk_score"
        else:
            entity = "technology"
            sort_by = "confidence"
    elif any(k in low for k in ("asset", "shadow", "subdomain", "host", "uat", "dev", "qa", "non-prod", "nonprod", "staging")):
        entity = "asset"
        sort_by = "criticality"
    else:
        entity = "finding"
        sort_by = "risk_score"

    # 2. Extract constrained filters per entity
    if entity == "asset":
        if "shadow" in low:
            filters.append(QueryFilter(field="is_shadow", op="eq", value=True))
        for env_tok, env_val in (
            ("uat", "UAT"),
            ("development", "Development"),
            ("dev", "Development"),
            ("qa", "QA"),
            ("production", "Production"),
            ("prod", "Production"),
        ):
            if re.search(rf"\b{env_tok}\b", low) and "non-prod" not in low and "nonprod" not in low:
                filters.append(QueryFilter(field="env", op="eq", value=env_val))
                break
        if "non-prod" in low or "nonprod" in low or "non production" in low:
            filters.append(QueryFilter(field="env", op="neq", value="Production"))

    elif entity == "api":
        if "undocumented" in low:
            filters.append(QueryFilter(field="documented", op="eq", value=False))
        elif "documented" in low:
            filters.append(QueryFilter(field="documented", op="eq", value=True))
        if "no auth" in low or "unauthenticated" in low or "auth none" in low:
            filters.append(QueryFilter(field="auth_type", op="eq", value="none"))
        elif "bearer" in low:
            filters.append(QueryFilter(field="auth_type", op="eq", value="bearer"))
        for atype in ("graphql", "soap", "rest"):
            if re.search(rf"\b{atype}\b", low):
                filters.append(QueryFilter(field="api_type", op="eq", value=atype.upper() if atype != "graphql" else "GraphQL"))
                break
        for env_tok, env_val in (("uat", "UAT"), ("production", "Production"), ("dev", "Development")):
            if re.search(rf"\b{env_tok}\b", low):
                filters.append(QueryFilter(field="env", op="eq", value=env_val))
                break

    elif entity == "technology":
        for prod_kw, prod_val in (
            ("apache", "http_server"),
            ("http_server", "http_server"),
            ("nginx", "nginx"),
            ("openssh", "openssh"),
            ("ssh", "openssh"),
            ("jquery", "jquery"),
            ("lodash", "lodash"),
            ("bootstrap", "bootstrap"),
            ("angular", "angular"),
            ("moment", "moment"),
            ("dompurify", "dompurify"),
            ("handlebars", "handlebars"),
        ):
            if re.search(rf"\b{prod_kw}\b", low):
                filters.append(QueryFilter(field="product", op="eq", value=prod_val))
                break
        if "js" in low or "javascript" in low or "library" in low or "libraries" in low:
            filters.append(QueryFilter(field="category", op="eq", value="js_library"))
        m_ver = re.search(r"version\s*(<=|>=|<|>|=)\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", low)
        if m_ver:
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
        for kind_kw, kind_val in (
            ("sri", "missing_sri"),
            ("dangling", "dangling_cname"),
            ("spf", "permissive_spf"),
            ("shadow", "shadow_asset"),
            ("non-prod", "exposed_nonprod"),
            ("nonprod", "exposed_nonprod"),
            ("graphql", "graphql_introspection"),
            ("js_vuln", "js_vuln"),
            ("osv", "js_vuln"),
            ("cve", "cve"),
        ):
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

    elif entity == "lookalike":
        if "unreviewed" in low:
            filters.append(QueryFilter(field="status", op="eq", value="unreviewed"))
        elif "confirmed" in low or "threat" in low:
            filters.append(QueryFilter(field="status", op="eq", value="confirmed_threat"))
        elif "benign" in low:
            filters.append(QueryFilter(field="status", op="eq", value="benign"))
        if "ct" in low or "certificate" in low:
            filters.append(QueryFilter(field="ct_observed", op="eq", value=True))

    # Generic numeric threshold extraction for risk_score / confidence / criticality
    m_risk = re.search(r"risk(?:_score)?\s*(>=|<=|>|<|=)\s*(\d+(?:\.\d+)?)", low)
    if m_risk and "risk_score" in ENTITY_SCHEMA[entity]:
        op_map = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte", "=": "eq"}
        filters.append(QueryFilter(field="risk_score", op=op_map[m_risk.group(1)], value=float(m_risk.group(2))))

    m_top = re.search(r"\btop\s+(\d{1,2})\b", low)
    if m_top:
        capped_limit = max(1, min(100, int(m_top.group(1))))

    q = StructuredQuery(
        entity=entity,  # type: ignore[arg-type]
        filters=filters,
        sort_by=sort_by,
        sort_dir=sort_dir,  # type: ignore[arg-type]
        limit=capped_limit,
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
            af = float(actual)
            ef = float(expected)
        except (TypeError, ValueError):
            return False
        if op == "eq": return af == ef
        if op == "neq": return af != ef
        if op == "gt": return af > ef
        if op == "gte": return af >= ef
        if op == "lt": return af < ef
        if op == "lte": return af <= ef
        return False

    astr = str(actual).lower()
    estr = str(expected).lower()
    if op == "eq": return astr == estr
    if op == "neq": return astr != estr
    if op == "contains": return estr in astr
    return False


def execute_validated_query(query: StructuredQuery, records: list[dict]) -> tuple[list[dict], str]:
    """Executes an already-validated StructuredQuery purely in controlled Python over typed entity dicts."""
    validate_structured_query(query)
    matched = [
        row for row in records
        if all(_compare_value(row.get(f.field), f.op, f.value, f.field) for f in query.filters)
    ]

    if query.sort_by:
        sb = query.sort_by
        matched.sort(
            key=lambda r: (
                float(r[sb]) if isinstance(r.get(sb), (int, float)) else str(r.get(sb) or "").lower()
            ),
            reverse=(query.sort_dir == "desc"),
        )

    limited = matched[: query.limit]
    if query.filters:
        fdesc = " AND ".join(f"{f.field} {f.op} {f.value!r}" for f in query.filters)
        expl = f"Filtered {query.entity} records where {fdesc} ({len(matched)} matched, returning {len(limited)})."
    else:
        expl = f"Returned {len(limited)} of {len(matched)} {query.entity} records ordered by {query.sort_by or 'default'} ({query.sort_dir})."
    return limited, expl
