"""The authenticated caller ("principal") and its effective entitlements.

A Principal is rebuilt from the database on every request (zero trust: no long-lived cached
grants). It is also published on a context variable so lower layers — OpenSearch search trimming,
FinOps metering, audit — can enforce policy without each call site passing it explicitly.
"""

from __future__ import annotations

import contextvars
from dataclasses import dataclass, field
from typing import Optional

from src.iam.permissions import Permission

# Data classification levels stamped on every indexed chunk.
CLASSIFICATION_LEVELS: dict[str, int] = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
CLASSIFICATION_NAMES: dict[int, str] = {v: k for k, v in CLASSIFICATION_LEVELS.items()}


@dataclass(frozen=True)
class SubscriptionView:
    code: str
    name: str
    rank: int
    max_classification: int
    default_model: str
    allowed_models: tuple[str, ...]
    max_top_k: int
    rate_limit_per_minute: int
    features: dict


@dataclass
class Principal:
    user_id: str
    user_code: str
    email: Optional[str]
    display_name: str
    is_main_admin: bool
    auth_method: str  # password | jwt | oidc | api_key | service
    groups: list[str] = field(default_factory=list)
    global_permissions: set[str] = field(default_factory=set)
    scoped_permissions: dict[str, set[str]] = field(default_factory=dict)  # subscription_code -> perms
    home_subscriptions: list[str] = field(default_factory=list)  # tiers the user is a member of
    visible_subscriptions: list[str] = field(default_factory=list)  # tiers whose data they may read
    subscriptions: dict[str, SubscriptionView] = field(default_factory=dict)  # all active tiers (lookup)
    attributes: dict = field(default_factory=dict)
    clearance: int = 1
    must_change_password: bool = False
    ip: str = ""

    # ── RBAC checks ────────────────────────────────────────────────────────
    def has(self, permission: Permission | str, subscription: str | None = None) -> bool:
        perm = permission.value if isinstance(permission, Permission) else permission
        if perm in self.global_permissions:
            return True
        if subscription is None:
            return any(perm in perms for perms in self.scoped_permissions.values())
        return perm in self.scoped_permissions.get(subscription.upper(), set())

    def subscriptions_with(self, permission: Permission | str) -> list[str]:
        """Subscriptions in which the principal holds ``permission`` (all active ones if global)."""
        perm = permission.value if isinstance(permission, Permission) else permission
        if perm in self.global_permissions:
            return sorted(self.subscriptions.keys())
        return sorted(code for code, perms in self.scoped_permissions.items() if perm in perms)

    @property
    def primary_subscription(self) -> Optional[str]:
        """Highest-ranked home tier; drives model / budget / rate-limit policy for the request."""
        homes = [self.subscriptions[c] for c in self.home_subscriptions if c in self.subscriptions]
        if not homes:
            return None
        return max(homes, key=lambda s: s.rank).code

    @property
    def acl_tokens(self) -> list[str]:
        """Document ACL tokens this principal matches (prefixed ACL entries)."""
        tokens = ["public", f"user:{self.user_code}"]
        tokens += [f"group:{g}" for g in self.groups]
        return tokens

    def effective_clearance(self, subscription: str) -> int:
        sub = self.subscriptions.get(subscription)
        cap = sub.max_classification if sub else 0
        return min(self.clearance, cap) if not self.is_main_admin else cap

    def to_public_dict(self) -> dict:
        return {
            "user_id": self.user_id,
            "user_code": self.user_code,
            "email": self.email,
            "display_name": self.display_name,
            "is_main_admin": self.is_main_admin,
            "auth_method": self.auth_method,
            "groups": self.groups,
            "home_subscriptions": self.home_subscriptions,
            "visible_subscriptions": self.visible_subscriptions,
            "primary_subscription": self.primary_subscription,
            "global_permissions": sorted(self.global_permissions),
            "scoped_permissions": {k: sorted(v) for k, v in self.scoped_permissions.items()},
            "attributes": self.attributes,
            "clearance": CLASSIFICATION_NAMES.get(self.clearance, str(self.clearance)),
            "must_change_password": self.must_change_password,
        }


_current_principal: contextvars.ContextVar[Optional[Principal]] = contextvars.ContextVar("current_principal", default=None)
_system_context: contextvars.ContextVar[bool] = contextvars.ContextVar("system_context", default=False)


def set_current_principal(principal: Optional[Principal]) -> contextvars.Token:
    return _current_principal.set(principal)


def reset_current_principal(token: contextvars.Token) -> None:
    _current_principal.reset(token)


def get_current_principal() -> Optional[Principal]:
    return _current_principal.get()


class system_context:
    """Explicitly mark trusted background work (e.g. ingestion DAG) that may bypass search trimming.

    Usage::

        with system_context():
            opensearch.get_chunks_by_paper(...)
    """

    def __enter__(self):
        self._token = _system_context.set(True)
        return self

    def __exit__(self, *exc):
        _system_context.reset(self._token)
        return False


def in_system_context() -> bool:
    return _system_context.get()
