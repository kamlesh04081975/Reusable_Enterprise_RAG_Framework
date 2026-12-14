"""Admin API: subscriptions, groups, roles, users, audit (scoped by subscription).

Who can do what
  MainAdmin (platform:admin)          everything; the only one who can create subscription types,
                                      edit budgets/models, manage roles and the *Admin groups.
  <Tier>Admin (sub:manage_users ...)  users and non-admin groups inside their own subscription only.

Privilege-escalation guards
  * A tier admin can never touch admin groups, MainAdmin users, or users who also belong to
    another subscription they do not manage.
  * Roles attached to a group must belong to that group's subscription family (no platform roles).
  * Clearance assigned to a user can never exceed the assigning admin's own clearance.
"""

from __future__ import annotations

import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload
from src.iam import crypto
from src.iam.deps import PrincipalDep, authorize, require
from src.iam.models import AuditLog, Group, Role, Subscription, User
from src.iam.permissions import (
    ALL_PERMISSIONS,
    GLOBAL_ONLY,
    TIER_ADMIN_PERMISSIONS,
    TIER_USER_PERMISSIONS,
    Permission,
    validate_permissions,
)
from src.iam.principal import CLASSIFICATION_LEVELS, CLASSIFICATION_NAMES, Principal
from src.iam.service import audit, revoke_all_sessions
from src.iam.store import get_store

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])

CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")
USER_CODE_RE = re.compile(r"^[A-Z][A-Z0-9]{1,31}$")


def _validate_email(v: Optional[str], allow_blank: bool = False) -> Optional[str]:
    if v is None:
        return None
    v = v.strip().lower()
    if v == "":
        return "" if allow_blank else None
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v) or len(v) > 255:
        raise ValueError("invalid email")
    return v


# ── Schemas ─────────────────────────────────────────────────────────────────
class SubscriptionIn(BaseModel):
    code: str = Field(..., description="e.g. PLATINUM")
    name: str = Field(..., min_length=1, max_length=100)
    description: str = ""
    rank: int = Field(0, ge=0, le=1000)
    inherits_lower_tiers: bool = True
    monthly_budget_usd: float = Field(0, ge=0)
    monthly_token_quota: int = Field(0, ge=0)
    per_user_monthly_budget_usd: float = Field(0, ge=0)
    default_model: str = "gpt-4o-mini"
    allowed_models: list[str] = []
    max_top_k: int = Field(10, ge=1, le=50)
    rate_limit_per_minute: int = Field(60, ge=1, le=10000)
    max_classification: int = Field(2, ge=0, le=3)
    features: dict = {}
    user_prefix: Optional[str] = Field(None, description="Prefix for user codes, e.g. P → P001")

    @field_validator("code")
    @classmethod
    def _code(cls, v: str) -> str:
        v = v.strip().upper()
        if not CODE_RE.match(v):
            raise ValueError("code must be 2-32 chars, A-Z/0-9/_ starting with a letter")
        return v


class SubscriptionPatch(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    rank: Optional[int] = Field(None, ge=0, le=1000)
    inherits_lower_tiers: Optional[bool] = None
    is_active: Optional[bool] = None
    monthly_budget_usd: Optional[float] = Field(None, ge=0)
    monthly_token_quota: Optional[int] = Field(None, ge=0)
    per_user_monthly_budget_usd: Optional[float] = Field(None, ge=0)
    default_model: Optional[str] = None
    allowed_models: Optional[list[str]] = None
    max_top_k: Optional[int] = Field(None, ge=1, le=50)
    rate_limit_per_minute: Optional[int] = Field(None, ge=1, le=10000)
    max_classification: Optional[int] = Field(None, ge=0, le=3)
    features: Optional[dict] = None


class GroupIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=100, pattern=r"^[A-Za-z][A-Za-z0-9_-]+$")
    description: str = ""
    subscription: Optional[str] = None
    roles: list[str] = []
    external_group_name: Optional[str] = None


class GroupPatch(BaseModel):
    description: Optional[str] = None
    roles: Optional[list[str]] = None
    external_group_name: Optional[str] = None
    add_members: list[str] = []
    remove_members: list[str] = []


class RoleIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=100, pattern=r"^[A-Za-z][A-Za-z0-9_-]+$")
    description: str = ""
    permissions: list[str]


class UserIn(BaseModel):
    user_code: str
    display_name: str = ""
    email: Optional[str] = None
    groups: list[str]
    attributes: dict = {}
    auth_provider: str = Field("local", pattern="^(local|oidc)$")
    monthly_budget_usd: Optional[float] = Field(None, ge=0)

    @field_validator("user_code")
    @classmethod
    def _code(cls, v: str) -> str:
        v = v.strip().upper()
        if not USER_CODE_RE.match(v):
            raise ValueError("user_code must be A-Z/0-9, starting with a letter (e.g. G004)")
        return v

    @field_validator("email")
    @classmethod
    def _email(cls, v: Optional[str]) -> Optional[str]:
        return _validate_email(v)


class UserPatch(BaseModel):
    display_name: Optional[str] = None
    email: Optional[str] = None
    is_active: Optional[bool] = None
    attributes: Optional[dict] = None
    auth_provider: Optional[str] = Field(None, pattern="^(local|oidc)$")
    monthly_budget_usd: Optional[float] = Field(None, ge=0)
    clear_monthly_budget: bool = False
    add_groups: list[str] = []
    remove_groups: list[str] = []

    @field_validator("email")
    @classmethod
    def _email(cls, v: Optional[str]) -> Optional[str]:
        return _validate_email(v, allow_blank=True)


# ── Scope helpers ───────────────────────────────────────────────────────────
def managed_subs(principal: Principal) -> set[str]:
    return set(principal.subscriptions_with(Permission.SUB_MANAGE_USERS))


def can_manage_admins(principal: Principal) -> bool:
    return principal.has(Permission.PLATFORM_MANAGE_ADMINS)


def _sub_code_of(group: Group, subs_by_id: dict[str, Subscription]) -> Optional[str]:
    return subs_by_id[group.subscription_id].code if group.subscription_id in subs_by_id else None


def _subs_by_id(s: Session) -> dict[str, Subscription]:
    return {x.id: x for x in s.scalars(select(Subscription)).all()}


def assert_group_manageable(principal: Principal, group: Group, subs_by_id: dict) -> None:
    if group.is_admin_group or group.subscription_id is None:
        if not can_manage_admins(principal):
            raise HTTPException(403, f"Only MainAdmin can manage the admin/platform group '{group.name}'")
        return
    code = _sub_code_of(group, subs_by_id)
    if code not in managed_subs(principal):
        raise HTTPException(403, f"You do not manage subscription {code}")


def assert_user_manageable(principal: Principal, user: User, subs_by_id: dict) -> None:
    if user.is_main_admin and not principal.is_main_admin:
        raise HTTPException(403, "Only MainAdmin can modify a MainAdmin user")
    if user.id == principal.user_id:
        return  # self-service limited by field checks
    for group in user.groups:
        assert_group_manageable(principal, group, subs_by_id)
    if not user.groups and not principal.has(Permission.PLATFORM_ADMIN):
        raise HTTPException(403, "Unassigned users can only be managed by MainAdmin")


def _check_clearance(principal: Principal, attributes: Optional[dict]) -> None:
    if not attributes or "clearance" not in attributes:
        return
    value = attributes["clearance"]
    level = value if isinstance(value, int) else CLASSIFICATION_LEVELS.get(str(value).lower())
    if level is None:
        raise HTTPException(422, "clearance must be public|internal|confidential|restricted")
    if level > principal.clearance and not principal.is_main_admin:
        raise HTTPException(403, "You cannot grant a clearance higher than your own")
    attributes["clearance"] = CLASSIFICATION_NAMES[level]


# Permissions that make someone an administrator. Only MainAdmin may hand these out, because admin
# membership must stay under MainAdmin's control (otherwise a tier admin could mint new admins by
# attaching an admin role to an ordinary user group).
ADMIN_LEVEL_PREFIXES = ("sub:", "ingest:", "hitl:", "platform:")


def _role_allowed_for_group(role: Role, group_sub: Optional[str], principal: Principal) -> None:
    perms = set(role.permissions or [])
    if group_sub is not None and perms & GLOBAL_ONLY:
        raise HTTPException(422, f"Role '{role.name}' contains platform permissions; cannot attach to a subscription group")
    if not principal.is_main_admin:
        own = principal.scoped_permissions.get(group_sub or "", set()) | principal.global_permissions
        if not perms <= own:
            raise HTTPException(403, f"Role '{role.name}' grants permissions you do not hold")
        admin_level = sorted(p for p in perms if p.startswith(ADMIN_LEVEL_PREFIXES))
        if admin_level:
            raise HTTPException(403, f"Only MainAdmin can attach administrative role '{role.name}' ({', '.join(admin_level)})")


def _assert_can_map_idp_group(principal: Principal, value: Optional[str]) -> None:
    # Mapping a local group to an IdP group pulls *every* member of that IdP group into it on SSO login,
    # which could grant access to users of other subscriptions. Reserved for MainAdmin.
    if value and not principal.has(Permission.PLATFORM_MANAGE_ADMINS):
        raise HTTPException(403, "Only MainAdmin can map a group to an identity-provider group")


def _user_dict(u: User, subs_by_id: dict) -> dict:
    return {
        "id": u.id,
        "user_code": u.user_code,
        "display_name": u.display_name,
        "email": u.email,
        "auth_provider": u.auth_provider,
        "is_active": u.is_active,
        "is_main_admin": u.is_main_admin,
        "is_dummy": u.is_dummy,
        "must_change_password": u.must_change_password,
        "attributes": u.attributes or {},
        "monthly_budget_usd": u.monthly_budget_usd,
        "groups": sorted(g.name for g in u.groups),
        "subscriptions": sorted({_sub_code_of(g, subs_by_id) for g in u.groups if g.subscription_id} - {None}),
        "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
        "locked": bool(u.locked_until),
    }


def _sub_dict(x: Subscription) -> dict:
    return {c.name: getattr(x, c.name) for c in Subscription.__table__.columns if c.name not in ("created_at", "updated_at")}


def _rid(request: Request) -> str:
    return getattr(request.state, "request_id", "")


# ── Overview ────────────────────────────────────────────────────────────────
@router.get("/overview")
async def overview(principal: PrincipalDep, request: Request) -> dict:
    scope = managed_subs(principal) | set(principal.subscriptions_with(Permission.SUB_VIEW_FINOPS)) | set(
        principal.subscriptions_with(Permission.INGEST_READ)
    )
    if not scope and not principal.is_main_admin:
        raise HTTPException(403, "No administrative scope")
    with get_store().session() as s:
        subs = s.scalars(select(Subscription).order_by(Subscription.rank.desc())).all()
        out = []
        for x in subs:
            if not principal.is_main_admin and x.code not in scope:
                continue
            users = s.execute(
                select(func.count(func.distinct(User.id)))
                .select_from(User)
                .join(User.groups)
                .where(Group.subscription_id == x.id)
            ).scalar_one()
            out.append({"code": x.code, "name": x.name, "rank": x.rank, "is_active": x.is_active, "users": users,
                        "monthly_budget_usd": x.monthly_budget_usd, "default_model": x.default_model})
    chunks = {}
    try:
        chunks = request.app.state.opensearch_client.count_by_subscription()
    except Exception:
        pass
    for row in out:
        row["indexed_chunks"] = chunks.get(row["code"], 0)
    return {"subscriptions": out, "me": principal.to_public_dict()}


# ── Subscriptions ───────────────────────────────────────────────────────────
@router.get("/subscriptions")
async def list_subscriptions(principal: PrincipalDep) -> list[dict]:
    with get_store().session() as s:
        rows = s.scalars(select(Subscription).order_by(Subscription.rank.desc())).all()
        visible = set(principal.home_subscriptions) | managed_subs(principal)
        return [_sub_dict(x) for x in rows if principal.is_main_admin or x.code in visible]


@router.post("/subscriptions", status_code=201)
async def create_subscription(
    body: SubscriptionIn, request: Request, principal: Principal = Depends(require(Permission.PLATFORM_MANAGE_SUBSCRIPTIONS))
) -> dict:
    """MainAdmin only: new subscription type + its default roles and groups (<Name>Admin, <Name>User)."""
    with get_store().session() as s:
        if s.scalars(select(Subscription).where(Subscription.code == body.code)).first():
            raise HTTPException(409, f"Subscription {body.code} already exists")
        data = body.model_dump(exclude={"user_prefix", "code"})
        sub = Subscription(code=body.code, **data)
        s.add(sub)
        s.flush()
        stem = re.sub(r"[^A-Za-z0-9]", "", body.name) or body.code.title()
        lower = stem[0].lower() + stem[1:]
        user_role = Role(name=f"{lower}Role", permissions=list(TIER_USER_PERMISSIONS), is_system=True,
                         description=f"End-user role for {body.code}")
        admin_role = Role(name=f"{lower}AdminRole", permissions=list(TIER_ADMIN_PERMISSIONS), is_system=True,
                          description=f"Admin role for {body.code}")
        for r in (user_role, admin_role):
            if s.scalars(select(Role).where(Role.name == r.name)).first():
                raise HTTPException(409, f"Role {r.name} already exists")
            s.add(r)
        s.flush()
        main_admin_group = s.scalars(select(Group).where(Group.name == "MainAdmin")).first()
        admin_group = Group(name=f"{stem}Admin", subscription_id=sub.id, is_admin_group=True, is_system=True,
                            parent_group_id=main_admin_group.id if main_admin_group else None,
                            external_group_name=f"{stem}Admin", description=f"Administrators of {body.code}")
        admin_group.roles = [user_role, admin_role]
        user_group = Group(name=f"{stem}User", subscription_id=sub.id, is_system=True,
                           external_group_name=f"{stem}User", description=f"Users of {body.code}")
        user_group.roles = [user_role]
        s.add_all([admin_group, user_group])
        audit(s, action="admin.subscription_create", decision="allow", principal=principal, resource=body.code,
              request_id=_rid(request), subscription_code=body.code)
        return {"subscription": _sub_dict(sub), "groups": [admin_group.name, user_group.name],
                "roles": [user_role.name, admin_role.name]}


@router.patch("/subscriptions/{code}")
async def update_subscription(
    code: str, body: SubscriptionPatch, request: Request,
    principal: Principal = Depends(require(Permission.PLATFORM_MANAGE_SUBSCRIPTIONS)),
) -> dict:
    with get_store().session() as s:
        sub = s.scalars(select(Subscription).where(Subscription.code == code.upper())).first()
        if sub is None:
            raise HTTPException(404, "Subscription not found")
        changes = body.model_dump(exclude_none=True)
        for k, v in changes.items():
            setattr(sub, k, v)
        audit(s, action="admin.subscription_update", decision="allow", principal=principal, resource=sub.code,
              request_id=_rid(request), subscription_code=sub.code, details={"changes": changes})
        return _sub_dict(sub)


# ── Roles ───────────────────────────────────────────────────────────────────
@router.get("/roles")
async def list_roles(principal: PrincipalDep) -> dict:
    if not (managed_subs(principal) or principal.is_main_admin):
        raise HTTPException(403, "No administrative scope")
    with get_store().session() as s:
        roles = s.scalars(select(Role).order_by(Role.name)).all()
        return {
            "roles": [{"name": r.name, "description": r.description, "permissions": r.permissions, "is_system": r.is_system} for r in roles],
            "all_permissions": sorted(ALL_PERMISSIONS),
        }


@router.post("/roles", status_code=201)
async def create_role(body: RoleIn, request: Request, principal: Principal = Depends(require(Permission.PLATFORM_MANAGE_ROLES))) -> dict:
    try:
        perms = validate_permissions(body.permissions)
    except ValueError as e:
        raise HTTPException(422, str(e))
    with get_store().session() as s:
        if s.scalars(select(Role).where(Role.name == body.name)).first():
            raise HTTPException(409, "Role exists")
        s.add(Role(name=body.name, description=body.description, permissions=perms))
        audit(s, action="admin.role_create", decision="allow", principal=principal, resource=body.name, request_id=_rid(request))
    return {"name": body.name, "permissions": perms}


# ── Groups ──────────────────────────────────────────────────────────────────
@router.get("/groups")
async def list_groups(principal: PrincipalDep) -> list[dict]:
    scope = managed_subs(principal)
    if not scope and not principal.is_main_admin:
        raise HTTPException(403, "No administrative scope")
    with get_store().session() as s:
        subs_by_id = _subs_by_id(s)
        groups = s.scalars(select(Group).options(selectinload(Group.roles), selectinload(Group.users)).order_by(Group.name)).all()
        parents = {g.id: g.name for g in groups}
        out = []
        for g in groups:
            code = _sub_code_of(g, subs_by_id)
            if not principal.is_main_admin and code not in scope:
                continue
            out.append({
                "name": g.name, "description": g.description, "subscription": code, "is_admin_group": g.is_admin_group,
                "parent": parents.get(g.parent_group_id), "external_group_name": g.external_group_name,
                "roles": sorted(r.name for r in g.roles), "members": sorted(u.user_code for u in g.users),
                "editable": principal.is_main_admin or (not g.is_admin_group and code in scope),
            })
        return out


@router.post("/groups", status_code=201)
async def create_group(body: GroupIn, request: Request, principal: PrincipalDep) -> dict:
    sub_code = body.subscription.upper() if body.subscription else None
    if sub_code:
        authorize(principal, Permission.SUB_MANAGE_GROUPS, subscription=sub_code, request=request)
    else:
        authorize(principal, Permission.PLATFORM_MANAGE_ADMINS, request=request)
    with get_store().session() as s:
        if s.scalars(select(Group).where(Group.name == body.name)).first():
            raise HTTPException(409, "Group exists")
        sub = s.scalars(select(Subscription).where(Subscription.code == sub_code)).first() if sub_code else None
        if sub_code and sub is None:
            raise HTTPException(404, "Subscription not found")
        _assert_can_map_idp_group(principal, body.external_group_name)
        roles = s.scalars(select(Role).where(Role.name.in_(body.roles))).all() if body.roles else []
        if len(roles) != len(set(body.roles)):
            raise HTTPException(422, "Unknown role in list")
        for r in roles:
            _role_allowed_for_group(r, sub_code, principal)
        g = Group(name=body.name, description=body.description, subscription_id=sub.id if sub else None,
                  external_group_name=body.external_group_name or None)
        g.roles = list(roles)
        s.add(g)
        audit(s, action="admin.group_create", decision="allow", principal=principal, resource=body.name,
              request_id=_rid(request), subscription_code=sub_code)
    return {"name": body.name, "subscription": sub_code, "roles": body.roles}


@router.patch("/groups/{name}")
async def update_group(name: str, body: GroupPatch, request: Request, principal: PrincipalDep) -> dict:
    with get_store().session() as s:
        subs_by_id = _subs_by_id(s)
        g = s.scalars(select(Group).options(selectinload(Group.roles), selectinload(Group.users)).where(Group.name == name)).first()
        if g is None:
            raise HTTPException(404, "Group not found")
        assert_group_manageable(principal, g, subs_by_id)
        code = _sub_code_of(g, subs_by_id)
        if code:
            authorize(principal, Permission.SUB_MANAGE_GROUPS, subscription=code, request=request)
        if body.description is not None:
            g.description = body.description
        if body.external_group_name is not None:
            _assert_can_map_idp_group(principal, body.external_group_name or "clear")
            g.external_group_name = body.external_group_name or None
        if body.roles is not None:
            roles = s.scalars(select(Role).where(Role.name.in_(body.roles))).all()
            if len(roles) != len(set(body.roles)):
                raise HTTPException(422, "Unknown role in list")
            for r in roles:
                _role_allowed_for_group(r, code, principal)
            g.roles = list(roles)
        for user_code in body.add_members + body.remove_members:
            u = s.scalars(select(User).options(selectinload(User.groups)).where(User.user_code == user_code.upper())).first()
            if u is None:
                raise HTTPException(404, f"User {user_code} not found")
            assert_user_manageable(principal, u, subs_by_id)
            if user_code in body.add_members and g not in u.groups:
                u.groups.append(g)
            if user_code in body.remove_members and g in u.groups:
                u.groups.remove(g)
        audit(s, action="admin.group_update", decision="allow", principal=principal, resource=name,
              request_id=_rid(request), subscription_code=code, details=body.model_dump())
        return {"name": g.name, "roles": sorted(r.name for r in g.roles), "members": sorted(u.user_code for u in g.users)}


# ── Users ───────────────────────────────────────────────────────────────────
@router.get("/users")
async def list_users(
    principal: PrincipalDep,
    subscription: Optional[str] = Query(None),
    q: Optional[str] = Query(None, max_length=100),
) -> list[dict]:
    readable = set(principal.subscriptions_with(Permission.SUB_READ_USERS))
    if not readable and not principal.is_main_admin:
        raise HTTPException(403, "No administrative scope")
    with get_store().session() as s:
        subs_by_id = _subs_by_id(s)
        stmt = select(User).options(selectinload(User.groups)).order_by(User.user_code)
        if q:
            like = f"%{q}%"
            stmt = stmt.where(or_(User.user_code.ilike(like), User.display_name.ilike(like), User.email.ilike(like)))
        out = []
        for u in s.scalars(stmt).all():
            d = _user_dict(u, subs_by_id)
            if subscription and subscription.upper() not in d["subscriptions"]:
                continue
            if not principal.is_main_admin:
                if not d["subscriptions"] or not set(d["subscriptions"]) <= readable:
                    continue
            out.append(d)
        return out


def _next_user_code(s: Session, prefix: str) -> str:
    existing = [c for (c,) in s.execute(select(User.user_code).where(User.user_code.like(f"{prefix}%"))).all()]
    nums = [int(c[len(prefix):]) for c in existing if c[len(prefix):].isdigit()]
    return f"{prefix}{(max(nums) + 1) if nums else 1:03d}"


@router.get("/users/next-code")
async def next_user_code(principal: PrincipalDep, prefix: str = Query(..., pattern=r"^[A-Z]{1,4}$")) -> dict:
    if not managed_subs(principal) and not principal.is_main_admin:
        raise HTTPException(403, "No administrative scope")
    with get_store().session() as s:
        return {"user_code": _next_user_code(s, prefix)}


@router.post("/users", status_code=201)
async def create_user(body: UserIn, request: Request, principal: PrincipalDep) -> dict:
    with get_store().session() as s:
        subs_by_id = _subs_by_id(s)
        if s.scalars(select(User).where(User.user_code == body.user_code)).first():
            raise HTTPException(409, "User code exists")
        if body.email and s.scalars(select(User).where(User.email == body.email)).first():
            raise HTTPException(409, "Email already used")
        groups = s.scalars(select(Group).where(Group.name.in_(body.groups))).all()
        if not groups or len(groups) != len(set(body.groups)):
            raise HTTPException(422, "At least one valid group is required")
        for g in groups:
            assert_group_manageable(principal, g, subs_by_id)
            code = _sub_code_of(g, subs_by_id)
            if code:
                authorize(principal, Permission.SUB_MANAGE_USERS, subscription=code, request=request)
        attrs = dict(body.attributes or {})
        _check_clearance(principal, attrs)
        if body.monthly_budget_usd is not None and not principal.has(Permission.SUB_MANAGE_BUDGET):
            raise HTTPException(403, "Setting budgets requires sub:manage_budget")
        temp_password = crypto.generate_password() if body.auth_provider == "local" else None
        user = User(
            user_code=body.user_code, display_name=body.display_name or body.user_code, email=body.email,
            auth_provider=body.auth_provider, password_hash=crypto.hash_password(temp_password) if temp_password else None,
            must_change_password=body.auth_provider == "local", attributes=attrs, monthly_budget_usd=body.monthly_budget_usd,
        )
        user.groups = list(groups)
        s.add(user)
        s.flush()
        audit(s, action="admin.user_create", decision="allow", principal=principal, resource=body.user_code,
              request_id=_rid(request), details={"groups": body.groups})
        result = _user_dict(user, subs_by_id)
    if temp_password:
        result["temporary_password"] = temp_password
        result["note"] = "Share securely; the user must change it at first login."
    return result


@router.patch("/users/{user_code}")
async def update_user(user_code: str, body: UserPatch, request: Request, principal: PrincipalDep) -> dict:
    with get_store().session() as s:
        subs_by_id = _subs_by_id(s)
        u = s.scalars(select(User).options(selectinload(User.groups)).where(User.user_code == user_code.upper())).first()
        if u is None:
            raise HTTPException(404, "User not found")
        is_self = u.id == principal.user_id
        assert_user_manageable(principal, u, subs_by_id)
        for g in u.groups:
            code = _sub_code_of(g, subs_by_id)
            if code and not is_self:
                authorize(principal, Permission.SUB_MANAGE_USERS, subscription=code, request=request)
        if is_self and not principal.is_main_admin:
            touches_access = (
                body.is_active is not None or body.attributes is not None or body.auth_provider is not None
                or body.monthly_budget_usd is not None or body.clear_monthly_budget
                or bool(body.add_groups) or bool(body.remove_groups)
            )
            if touches_access:
                raise HTTPException(403, "You cannot change your own access settings")
        if body.display_name is not None:
            u.display_name = body.display_name
        if body.email is not None:
            if body.email and s.scalars(select(User).where(User.email == body.email, User.id != u.id)).first():
                raise HTTPException(409, "Email already used")
            u.email = body.email or None
        if body.is_active is not None:
            u.is_active = body.is_active
            if not body.is_active:
                revoke_all_sessions(s, u)
        if body.attributes is not None:
            attrs = dict(body.attributes)
            _check_clearance(principal, attrs)
            u.attributes = attrs
        if body.auth_provider is not None and body.auth_provider != u.auth_provider:
            # Convert dummy → real SSO user (or back). SSO conversion requires an email to link on.
            if body.auth_provider == "oidc" and not (body.email or u.email):
                raise HTTPException(422, "Set the user's corporate email before converting to SSO")
            u.auth_provider = body.auth_provider
            u.external_subject = None
            if body.auth_provider == "oidc":
                u.password_hash = None
                u.must_change_password = False
            u.is_dummy = False
            revoke_all_sessions(s, u)
        if body.monthly_budget_usd is not None or body.clear_monthly_budget:
            if not principal.has(Permission.SUB_MANAGE_BUDGET):
                raise HTTPException(403, "Setting budgets requires sub:manage_budget")
            u.monthly_budget_usd = None if body.clear_monthly_budget else body.monthly_budget_usd
        for name in body.add_groups + body.remove_groups:
            g = s.scalars(select(Group).where(Group.name == name)).first()
            if g is None:
                raise HTTPException(404, f"Group {name} not found")
            assert_group_manageable(principal, g, subs_by_id)
            if name in body.add_groups and g not in u.groups:
                u.groups.append(g)
            if name in body.remove_groups and g in u.groups:
                u.groups.remove(g)
        audit(s, action="admin.user_update", decision="allow", principal=principal, resource=u.user_code,
              request_id=_rid(request), details=body.model_dump(exclude_none=True))
        return _user_dict(u, subs_by_id)


@router.post("/users/{user_code}/reset-password")
async def reset_password(user_code: str, request: Request, principal: PrincipalDep) -> dict:
    with get_store().session() as s:
        subs_by_id = _subs_by_id(s)
        u = s.scalars(select(User).options(selectinload(User.groups)).where(User.user_code == user_code.upper())).first()
        if u is None:
            raise HTTPException(404, "User not found")
        if u.id == principal.user_id:
            raise HTTPException(400, "Use change-password for your own account")
        assert_user_manageable(principal, u, subs_by_id)
        for g in u.groups:
            code = _sub_code_of(g, subs_by_id)
            if code:
                authorize(principal, Permission.SUB_MANAGE_USERS, subscription=code, request=request)
        if u.auth_provider != "local":
            raise HTTPException(400, "SSO users reset their password at the identity provider")
        temp = crypto.generate_password()
        u.password_hash = crypto.hash_password(temp)
        u.must_change_password = True
        u.failed_logins, u.locked_until = 0, None
        revoke_all_sessions(s, u)
        audit(s, action="admin.user_reset_password", decision="allow", principal=principal, resource=u.user_code, request_id=_rid(request))
    return {"user_code": user_code.upper(), "temporary_password": temp}


@router.post("/users/{user_code}/revoke-sessions")
async def revoke_sessions(user_code: str, request: Request, principal: PrincipalDep) -> dict:
    with get_store().session() as s:
        subs_by_id = _subs_by_id(s)
        u = s.scalars(select(User).options(selectinload(User.groups)).where(User.user_code == user_code.upper())).first()
        if u is None:
            raise HTTPException(404, "User not found")
        assert_user_manageable(principal, u, subs_by_id)
        revoke_all_sessions(s, u)
        audit(s, action="admin.user_revoke_sessions", decision="allow", principal=principal, resource=u.user_code, request_id=_rid(request))
    return {"ok": True}


# ── Audit ───────────────────────────────────────────────────────────────────
@router.get("/audit")
async def audit_log(
    principal: PrincipalDep,
    limit: int = Query(200, ge=1, le=1000),
    subscription: Optional[str] = None,
    action: Optional[str] = Query(None, max_length=100),
    decision: Optional[str] = Query(None, pattern="^(allow|deny|info)$"),
    user_code: Optional[str] = Query(None, max_length=32),
) -> list[dict]:
    scope = set(principal.subscriptions_with(Permission.SUB_VIEW_AUDIT))
    full = principal.has(Permission.PLATFORM_VIEW_AUDIT)
    if not scope and not full:
        raise HTTPException(403, "No audit scope")
    with get_store().session() as s:
        stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
        if not full:
            stmt = stmt.where(AuditLog.subscription_code.in_(scope))
        if subscription:
            stmt = stmt.where(AuditLog.subscription_code == subscription.upper())
        if action:
            stmt = stmt.where(AuditLog.action.like(f"{action}%"))
        if decision:
            stmt = stmt.where(AuditLog.decision == decision)
        if user_code:
            stmt = stmt.where(AuditLog.user_code == user_code.upper())
        return [
            {"id": r.id, "ts": r.ts.isoformat() if r.ts else None, "request_id": r.request_id, "user_code": r.user_code,
             "subscription": r.subscription_code, "action": r.action, "resource": r.resource, "decision": r.decision,
             "reason": r.reason, "ip": r.ip}
            for r in s.scalars(stmt).all()
        ]
