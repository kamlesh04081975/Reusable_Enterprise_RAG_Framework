"""Idempotent IAM seeder (subscriptions → roles → groups → users)."""

from __future__ import annotations

import logging
from pathlib import Path

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session
from src.iam import crypto
from src.iam.models import Group, Role, Subscription, User
from src.iam.permissions import validate_permissions

logger = logging.getLogger(__name__)

SUB_FIELDS = (
    "name", "description", "rank", "inherits_lower_tiers", "monthly_budget_usd", "monthly_token_quota",
    "per_user_monthly_budget_usd", "default_model", "allowed_models", "max_top_k", "rate_limit_per_minute",
    "max_classification", "features",
)


def seed_from_dict(session: Session, data: dict, default_password: str = "", environment: str = "development") -> dict:
    created = {"subscriptions": 0, "roles": 0, "groups": 0, "users": 0}
    generated_passwords: dict[str, str] = {}

    subs: dict[str, Subscription] = {s.code: s for s in session.scalars(select(Subscription)).all()}
    for raw in data.get("subscriptions", []):
        code = raw["code"].upper()
        if code in subs:
            continue
        sub = Subscription(code=code, **{k: raw[k] for k in SUB_FIELDS if k in raw})
        session.add(sub)
        subs[code] = sub
        created["subscriptions"] += 1
    session.flush()

    roles: dict[str, Role] = {r.name: r for r in session.scalars(select(Role)).all()}
    for raw in data.get("roles", []):
        if raw["name"] in roles:
            continue
        role = Role(
            name=raw["name"],
            description=raw.get("description", ""),
            permissions=validate_permissions(raw.get("permissions", [])),
            is_system=True,
        )
        session.add(role)
        roles[role.name] = role
        created["roles"] += 1
    session.flush()

    groups: dict[str, Group] = {g.name: g for g in session.scalars(select(Group)).all()}
    pending_parents: list[tuple[Group, str]] = []
    for raw in data.get("groups", []):
        if raw["name"] in groups:
            continue
        sub_code = raw.get("subscription")
        group = Group(
            name=raw["name"],
            description=raw.get("description", ""),
            subscription_id=subs[sub_code.upper()].id if sub_code else None,
            is_admin_group=bool(raw.get("is_admin_group", False)),
            external_group_name=raw.get("external_group_name"),
            is_system=True,
        )
        group.roles = [roles[r] for r in raw.get("roles", [])]
        session.add(group)
        groups[group.name] = group
        if raw.get("parent"):
            pending_parents.append((group, raw["parent"]))
        created["groups"] += 1
    session.flush()
    for group, parent_name in pending_parents:
        group.parent_group_id = groups[parent_name].id

    existing_codes = {u.user_code for u in session.scalars(select(User)).all()}
    for raw in data.get("users", []):
        code = raw["code"].upper()
        if code in existing_codes:
            continue
        if default_password:
            password = default_password
        elif environment == "development":
            password = crypto.generate_password()
            generated_passwords[code] = password
        else:
            password = ""  # production: no password; use SSO or an admin reset
        user = User(
            user_code=code,
            email=(raw.get("email") or None),
            display_name=raw.get("name", code),
            auth_provider="local",
            password_hash=crypto.hash_password(password) if password else None,
            must_change_password=True,
            is_main_admin=bool(raw.get("main_admin", False)),
            is_dummy=True,
            attributes=raw.get("attributes", {}),
        )
        user.groups = [groups[g] for g in raw.get("groups", [])]
        session.add(user)
        created["users"] += 1
    session.flush()

    if generated_passwords:
        lines = "\n".join(f"    {c}: {p}" for c, p in sorted(generated_passwords.items()))
        logger.warning(
            "\n================ DEV SEED CREDENTIALS (shown once) ================\n"
            f"{lines}\n"
            "Set IAM__SEED_DEFAULT_PASSWORD to choose your own. Users must change it on first login.\n"
            "=================================================================="
        )
    logger.info(f"IAM seed complete: {created}")
    return {"created": created, "generated_passwords": generated_passwords}


def seed_from_file(session: Session, path: str, default_password: str = "", environment: str = "development") -> dict:
    p = Path(path)
    if not p.exists():
        logger.warning(f"Seed file {p} not found; skipping IAM seed")
        return {"created": {}, "generated_passwords": {}}
    return seed_from_dict(session, yaml.safe_load(p.read_text()) or {}, default_password, environment)
