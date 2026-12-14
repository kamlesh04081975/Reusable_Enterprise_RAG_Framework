"""Attribute-Based Access Control (ABAC) policy engine.

RBAC answers "may this role ever do X?". ABAC then narrows the decision using attributes of the
*subject* (user attributes such as department, clearance, region), the *resource* (subscription,
classification, department of the data) and the *environment* (time of day, IP address).

Evaluation model (XACML-style, deny-overrides):
  1. RBAC must grant the permission, otherwise DENY.
  2. Every ``deny`` policy whose target + conditions match → DENY (first match reported).
  3. Every ``require`` policy whose target matches must have its conditions satisfied → else DENY.
  4. Otherwise ALLOW.

Policies are plain YAML (``config/iam/abac_policies.yaml``) so a client copy of the framework can
change them without code. New condition operators can be registered at runtime::

    from src.iam.abac import register_operator
    register_operator("is_weekday", lambda actual, expected: actual < 5)

Document-level ABAC (which chunks a user can retrieve) is enforced separately by
``src/iam/access_filter.py`` because it must be pushed down into the search query.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import yaml
from src.iam.principal import Principal

logger = logging.getLogger(__name__)

IST = timezone(timedelta(hours=5, minutes=30))


def _between(actual, expected) -> bool:
    lo, hi = expected
    return actual is not None and lo <= actual <= hi


def _cidr(actual, expected) -> bool:
    if not actual:
        return False
    try:
        ip = ipaddress.ip_address(actual)
    except ValueError:
        return False
    networks = expected if isinstance(expected, list) else [expected]
    return any(ip in ipaddress.ip_network(n, strict=False) for n in networks)


_OPERATORS: dict[str, Callable[[Any, Any], bool]] = {
    "eq": lambda a, e: a == e,
    "ne": lambda a, e: a != e,
    "in": lambda a, e: a in (e or []),
    "not_in": lambda a, e: a not in (e or []),
    "gt": lambda a, e: a is not None and a > e,
    "gte": lambda a, e: a is not None and a >= e,
    "lt": lambda a, e: a is not None and a < e,
    "lte": lambda a, e: a is not None and a <= e,
    "contains": lambda a, e: a is not None and e in a,
    "between": _between,
    "not_between": lambda a, e: not _between(a, e),
    "cidr": _cidr,
    "not_cidr": lambda a, e: not _cidr(a, e),
    "exists": lambda a, e: (a is not None) == bool(e),
    "eq_attr": None,  # resolved specially: compare against another attribute path
}


def register_operator(name: str, fn: Callable[[Any, Any], bool]) -> None:
    """Extension point for business-specific conditions."""
    _OPERATORS[name] = fn


@dataclass
class Condition:
    attr: str
    op: str
    value: Any = None


@dataclass
class Policy:
    id: str
    effect: str  # deny | require
    actions: list[str]
    description: str = ""
    conditions_all: list[Condition] = field(default_factory=list)
    conditions_any: list[Condition] = field(default_factory=list)
    exempt_if: list[Condition] = field(default_factory=list)
    enabled: bool = True

    def targets(self, action: str) -> bool:
        return any(fnmatch.fnmatch(action, pattern) for pattern in self.actions)


@dataclass
class Decision:
    allowed: bool
    reason: str
    policy_id: Optional[str] = None


@dataclass
class DocumentRules:
    """Settings that shape the document-level search filter."""

    enforce_department: bool = False
    department_exempt_permissions: list[str] = field(default_factory=list)
    enforce_classification: bool = True


class ABACEngine:
    def __init__(self, policies: list[Policy] | None = None, document_rules: DocumentRules | None = None):
        self.policies = policies or []
        self.document_rules = document_rules or DocumentRules()

    # ── Loading ─────────────────────────────────────────────────────────────
    @classmethod
    def from_file(cls, path: str | Path) -> "ABACEngine":
        p = Path(path)
        if not p.exists():
            logger.warning(f"ABAC policy file not found at {p}; running with RBAC only")
            return cls()
        data = yaml.safe_load(p.read_text()) or {}
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> "ABACEngine":
        def conds(items):
            return [Condition(attr=c["attr"], op=c["op"], value=c.get("value")) for c in (items or [])]

        policies = []
        for raw in data.get("policies", []):
            when = raw.get("when", {}) or {}
            policy = Policy(
                id=raw["id"],
                effect=raw.get("effect", "deny"),
                actions=raw.get("actions", ["*"]),
                description=raw.get("description", ""),
                conditions_all=conds(when.get("all")),
                conditions_any=conds(when.get("any")),
                exempt_if=conds(raw.get("exempt_if")),
                enabled=raw.get("enabled", True),
            )
            for c in policy.conditions_all + policy.conditions_any + policy.exempt_if:
                if c.op not in _OPERATORS:
                    raise ValueError(f"Policy {policy.id}: unknown operator '{c.op}'")
            if policy.effect not in ("deny", "require"):
                raise ValueError(f"Policy {policy.id}: effect must be 'deny' or 'require'")
            policies.append(policy)
        dr = data.get("document_rules", {}) or {}
        rules = DocumentRules(
            enforce_department=bool(dr.get("enforce_department", False)),
            department_exempt_permissions=list(dr.get("department_exempt_permissions", [])),
            enforce_classification=bool(dr.get("enforce_classification", True)),
        )
        return cls(policies, rules)

    # ── Evaluation ──────────────────────────────────────────────────────────
    @staticmethod
    def build_context(principal: Principal, resource: dict | None, env: dict | None) -> dict:
        now = datetime.now(IST)
        environment = {"hour_ist": now.hour, "weekday": now.weekday(), "ip": principal.ip}
        environment.update(env or {})
        return {
            "subject": {
                "user_code": principal.user_code,
                "email": principal.email,
                "is_main_admin": principal.is_main_admin,
                "groups": principal.groups,
                "home_subscriptions": principal.home_subscriptions,
                "primary_subscription": principal.primary_subscription,
                "clearance": principal.clearance,
                "auth_method": principal.auth_method,
                "attributes": principal.attributes or {},
            },
            "resource": resource or {},
            "env": environment,
        }

    @staticmethod
    def _resolve(ctx: dict, path: str) -> Any:
        node: Any = ctx
        for part in path.split("."):
            if isinstance(node, dict):
                node = node.get(part)
            else:
                return None
        return node

    def _check(self, ctx: dict, cond: Condition) -> bool:
        actual = self._resolve(ctx, cond.attr)
        if cond.op == "eq_attr":
            return actual is not None and actual == self._resolve(ctx, str(cond.value))
        try:
            return bool(_OPERATORS[cond.op](actual, cond.value))
        except TypeError:
            return False

    def _matches(self, ctx: dict, policy: Policy) -> bool:
        all_ok = all(self._check(ctx, c) for c in policy.conditions_all)
        any_ok = True if not policy.conditions_any else any(self._check(ctx, c) for c in policy.conditions_any)
        return all_ok and any_ok

    def evaluate(
        self, principal: Principal, action: str, resource: dict | None = None, env: dict | None = None
    ) -> Decision:
        ctx = self.build_context(principal, resource, env)
        for policy in self.policies:
            if not policy.enabled or not policy.targets(action):
                continue
            if policy.exempt_if and all(self._check(ctx, c) for c in policy.exempt_if):
                continue
            matched = self._matches(ctx, policy)
            if policy.effect == "deny" and matched:
                return Decision(False, policy.description or f"denied by policy {policy.id}", policy.id)
            if policy.effect == "require" and not matched:
                return Decision(False, policy.description or f"requirement {policy.id} not met", policy.id)
        return Decision(True, "allowed")


_engine: ABACEngine | None = None


def get_abac_engine() -> ABACEngine:
    global _engine
    if _engine is None:
        from src.config import get_settings

        _engine = ABACEngine.from_file(get_settings().iam.abac_policy_file)
    return _engine


def set_abac_engine(engine: ABACEngine) -> None:
    global _engine
    _engine = engine
