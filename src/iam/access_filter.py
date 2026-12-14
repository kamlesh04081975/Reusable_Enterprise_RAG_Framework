"""Document-level security trimming pushed down into OpenSearch.

Every chunk is stamped at ingestion with:
    subscription_tier     keyword   GOLD | SILVER | BRONZE | <custom>
    acl                   keyword[] "public" | "group:<GroupName>" | "user:<UserCode>"
    classification_level  integer   0 public, 1 internal, 2 confidential, 3 restricted
    department            keyword   optional (ABAC)

A principal may see a chunk only when ALL hold:
    * chunk.subscription_tier ∈ principal.visible_subscriptions
    * chunk.classification_level ≤ effective clearance for that tier
    * chunk.acl ∩ principal.acl_tokens ≠ ∅
    * (optional ABAC) chunk.department is empty or equals the user's department

The filter is built from the principal on the server side; nothing from the request body can widen
it. With no principal and no explicit system context, the filter matches nothing (fail closed).
"""

from __future__ import annotations

from typing import Any, Optional

from src.iam.abac import DocumentRules, get_abac_engine
from src.iam.principal import Principal, get_current_principal, in_system_context

MATCH_NOTHING: dict[str, Any] = {"bool": {"must_not": [{"match_all": {}}]}}


def build_access_filter(principal: Optional[Principal], rules: DocumentRules | None = None) -> dict[str, Any]:
    if principal is None:
        return MATCH_NOTHING
    if not principal.visible_subscriptions:
        return MATCH_NOTHING

    rules = rules or get_abac_engine().document_rules

    per_tier = []
    for tier in principal.visible_subscriptions:
        clauses: list[dict[str, Any]] = [{"term": {"subscription_tier": tier}}]
        if rules.enforce_classification:
            clauses.append({"range": {"classification_level": {"lte": principal.effective_clearance(tier)}}})
        per_tier.append({"bool": {"filter": clauses}})

    must: list[dict[str, Any]] = [
        {"bool": {"should": per_tier, "minimum_should_match": 1}},
        {"terms": {"acl": principal.acl_tokens}},
    ]

    if rules.enforce_department and not principal.is_main_admin:
        exempt = any(principal.has(p) for p in rules.department_exempt_permissions)
        if not exempt:
            department = (principal.attributes or {}).get("department")
            dept_should: list[dict[str, Any]] = [{"bool": {"must_not": [{"exists": {"field": "department"}}]}}]
            if department:
                dept_should.append({"term": {"department": department}})
            must.append({"bool": {"should": dept_should, "minimum_should_match": 1}})

    return {"bool": {"filter": must}}


def current_access_filter() -> Optional[dict[str, Any]]:
    """Filter for the current request context.

    Returns ``None`` only for explicitly trusted system work (``system_context``), meaning
    "no trimming". Any other caller without a principal gets MATCH_NOTHING.
    """
    if in_system_context():
        return None
    return build_access_filter(get_current_principal())
