"""Permission catalogue + implication map (RBAC).

Only *granted* permissions are stored on roles; implied permissions are expanded at read time. This keeps the
stored data small and lets you add a new fine-grained permission without migrating roles.

Scope:
* Permissions granted through a group that belongs to a subscription are *scoped* to that
  subscription (e.g. GoldenAdmin's ``sub:manage_users`` applies to GOLD only).
* Permissions granted through a platform group (no subscription, e.g. MainAdmin) are global.
"""

from __future__ import annotations

from enum import Enum


class Permission(str, Enum):
    # ── Data plane (end users) ─────────────────────────────────────────────
    QUERY_SEARCH = "query:search"
    QUERY_ASK = "query:ask"
    QUERY_AGENTIC = "query:agentic"
    QUERY_WEB = "query:web"  # allow the agent to call internet tools
    QUERY_CHOOSE_MODEL = "query:choose_model"
    FEEDBACK_WRITE = "feedback:write"

    # ── Data ingestion ──────────────────────────────────────────────────────
    INGEST_READ = "ingest:read"
    INGEST_UPLOAD = "ingest:upload"
    INGEST_DELETE = "ingest:delete"

    # ── Subscription administration (scoped to a subscription) ─────────────
    SUB_READ_USERS = "sub:read_users"
    SUB_MANAGE_USERS = "sub:manage_users"
    SUB_MANAGE_GROUPS = "sub:manage_groups"
    SUB_VIEW_FINOPS = "sub:view_finops"
    SUB_MANAGE_BUDGET = "sub:manage_budget"
    SUB_VIEW_AUDIT = "sub:view_audit"
    HITL_APPROVE = "hitl:approve"

    # ── Platform administration (global; MainAdmin only) ───────────────────
    PLATFORM_MANAGE_SUBSCRIPTIONS = "platform:manage_subscriptions"
    PLATFORM_MANAGE_ROLES = "platform:manage_roles"
    PLATFORM_MANAGE_ADMINS = "platform:manage_admins"
    PLATFORM_VIEW_AUDIT = "platform:view_audit"
    PLATFORM_VIEW_FINOPS = "platform:view_finops"
    PLATFORM_ADMIN = "platform:admin"  # super-permission


ALL_PERMISSIONS: frozenset[str] = frozenset(p.value for p in Permission)

# Permissions that only make sense globally. They are ignored if granted via a subscription group.
GLOBAL_ONLY: frozenset[str] = frozenset(
    {
        Permission.PLATFORM_MANAGE_SUBSCRIPTIONS.value,
        Permission.PLATFORM_MANAGE_ROLES.value,
        Permission.PLATFORM_MANAGE_ADMINS.value,
        Permission.PLATFORM_VIEW_AUDIT.value,
        Permission.PLATFORM_VIEW_FINOPS.value,
        Permission.PLATFORM_ADMIN.value,
    }
)

IMPLIED_PERMISSIONS: dict[str, set[str]] = {
    Permission.QUERY_AGENTIC.value: {Permission.QUERY_ASK.value},
    Permission.QUERY_ASK.value: {Permission.QUERY_SEARCH.value, Permission.FEEDBACK_WRITE.value},
    Permission.INGEST_UPLOAD.value: {Permission.INGEST_READ.value},
    Permission.INGEST_DELETE.value: {Permission.INGEST_READ.value},
    Permission.SUB_MANAGE_USERS.value: {Permission.SUB_READ_USERS.value},
    Permission.SUB_MANAGE_GROUPS.value: {Permission.SUB_READ_USERS.value},
    Permission.SUB_MANAGE_BUDGET.value: {Permission.SUB_VIEW_FINOPS.value},
    Permission.PLATFORM_VIEW_FINOPS.value: {Permission.SUB_VIEW_FINOPS.value},
    Permission.PLATFORM_VIEW_AUDIT.value: {Permission.SUB_VIEW_AUDIT.value},
    Permission.PLATFORM_MANAGE_ADMINS.value: {Permission.SUB_MANAGE_USERS.value, Permission.SUB_MANAGE_GROUPS.value},
}


def expand_permissions(granted: set[str]) -> set[str]:
    """Return granted ∪ everything transitively implied. PLATFORM_ADMIN implies all."""
    if Permission.PLATFORM_ADMIN.value in granted:
        return set(ALL_PERMISSIONS)
    result = set(p for p in granted if p in ALL_PERMISSIONS)
    stack = list(result)
    while stack:
        current = stack.pop()
        for implied in IMPLIED_PERMISSIONS.get(current, set()):
            if implied not in result:
                result.add(implied)
                stack.append(implied)
    return result


def validate_permissions(values: list[str]) -> list[str]:
    unknown = [v for v in values if v not in ALL_PERMISSIONS]
    if unknown:
        raise ValueError(f"Unknown permission(s): {', '.join(unknown)}")
    return sorted(set(values))


# Default bundles used by the seeder and by "create subscription" in the admin UI.
TIER_USER_PERMISSIONS: list[str] = [
    Permission.QUERY_AGENTIC.value,
    Permission.QUERY_ASK.value,
    Permission.QUERY_SEARCH.value,
    Permission.FEEDBACK_WRITE.value,
]

TIER_ADMIN_PERMISSIONS: list[str] = [
    Permission.INGEST_UPLOAD.value,
    Permission.INGEST_DELETE.value,
    Permission.SUB_MANAGE_USERS.value,
    Permission.SUB_MANAGE_GROUPS.value,
    Permission.SUB_MANAGE_BUDGET.value,
    Permission.SUB_VIEW_AUDIT.value,
    Permission.HITL_APPROVE.value,
    Permission.QUERY_CHOOSE_MODEL.value,
]

MAIN_ADMIN_PERMISSIONS: list[str] = [Permission.PLATFORM_ADMIN.value]
