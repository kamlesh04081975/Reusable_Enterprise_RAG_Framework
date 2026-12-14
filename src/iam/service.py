"""IAM service: authentication, principal resolution, token lifecycle and audit."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload
from src.iam import crypto
from src.iam.models import ApiKey, AuditLog, Group, RefreshToken, Subscription, User
from src.iam.permissions import GLOBAL_ONLY, expand_permissions
from src.iam.principal import CLASSIFICATION_LEVELS, Principal, SubscriptionView
from src.security.pii import redact_pii

logger = logging.getLogger(__name__)


class AuthError(Exception):
    def __init__(self, message: str, status_code: int = 401):
        super().__init__(message)
        self.status_code = status_code


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── Principal resolution ─────────────────────────────────────────────────────
def subscription_view(sub: Subscription) -> SubscriptionView:
    return SubscriptionView(
        code=sub.code,
        name=sub.name,
        rank=sub.rank or 0,
        max_classification=sub.max_classification if sub.max_classification is not None else 3,
        default_model=sub.default_model or "",
        allowed_models=tuple(sub.allowed_models or []),
        max_top_k=sub.max_top_k or 10,
        rate_limit_per_minute=sub.rate_limit_per_minute or 60,
        features=dict(sub.features or {}),
    )


def _parse_clearance(value) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, int):
        return max(0, min(3, value))
    return CLASSIFICATION_LEVELS.get(str(value).lower())


def build_principal(session: Session, user: User, auth_method: str, ip: str = "") -> Principal:
    if not user.is_active:
        raise AuthError("User is disabled", 403)

    subs = session.scalars(select(Subscription).where(Subscription.is_active.is_(True))).all()
    sub_by_id = {s.id: s for s in subs}
    views = {s.code: subscription_view(s) for s in subs}

    global_granted: set[str] = set()
    scoped_granted: dict[str, set[str]] = {}
    home: set[str] = set()
    is_admin_somewhere = False

    for group in user.groups:
        granted = {p for role in group.roles for p in (role.permissions or [])}
        if group.is_admin_group:
            is_admin_somewhere = True
        if group.subscription_id:
            sub = sub_by_id.get(group.subscription_id)
            if sub is None:  # inactive subscription → its grants don't apply
                continue
            home.add(sub.code)
            scoped_granted.setdefault(sub.code, set()).update(granted - GLOBAL_ONLY)
        else:
            global_granted |= granted

    if user.is_main_admin:
        global_granted.add("platform:admin")

    global_perms = expand_permissions(global_granted)
    scoped_perms = {code: expand_permissions(perms) for code, perms in scoped_granted.items()}

    # Data visibility: own tiers + lower tiers when the subscription inherits them.
    if user.is_main_admin or "platform:admin" in global_perms:
        visible = set(views.keys())
    else:
        visible = set(home)
        for code in home:
            s = next((x for x in subs if x.code == code), None)
            if s and s.inherits_lower_tiers:
                visible |= {x.code for x in subs if (x.rank or 0) < (s.rank or 0)}

    attrs = dict(user.attributes or {})
    clearance = _parse_clearance(attrs.get("clearance"))
    if clearance is None:
        clearance = 3 if user.is_main_admin else (2 if is_admin_somewhere else 1)

    return Principal(
        user_id=user.id,
        user_code=user.user_code,
        email=user.email,
        display_name=user.display_name or user.user_code,
        is_main_admin=bool(user.is_main_admin),
        auth_method=auth_method,
        groups=sorted(g.name for g in user.groups),
        global_permissions=global_perms,
        scoped_permissions=scoped_perms,
        home_subscriptions=sorted(home),
        visible_subscriptions=sorted(visible),
        subscriptions=views,
        attributes=attrs,
        clearance=clearance,
        must_change_password=bool(user.must_change_password and user.auth_provider == "local"),
        ip=ip,
    )


def load_user(session: Session, user_id: str) -> Optional[User]:
    return session.scalars(
        select(User).options(selectinload(User.groups).selectinload(Group.roles)).where(User.id == user_id)
    ).first()


def find_user_by_login(session: Session, login: str) -> Optional[User]:
    login = (login or "").strip()
    q = select(User).options(selectinload(User.groups).selectinload(Group.roles))
    user = session.scalars(q.where(User.user_code == login.upper())).first()
    if user is None and "@" in login:
        user = session.scalars(q.where(User.email == login.lower())).first()
    return user


# ── Password login ───────────────────────────────────────────────────────────
def authenticate_password(session: Session, login: str, password: str, max_failed: int, lockout_minutes: int) -> User:
    user = find_user_by_login(session, login)
    if user is None:
        crypto.verify_password(password, None)  # equalise timing
        raise AuthError("Invalid credentials")
    if user.locked_until and _aware(user.locked_until) > _now():
        raise AuthError("Account temporarily locked after repeated failures", 423)
    if not user.is_active:
        raise AuthError("Invalid credentials")
    if user.auth_provider != "local" or not user.password_hash:
        raise AuthError("This account signs in with SSO", 400)
    if not crypto.verify_password(password, user.password_hash):
        user.failed_logins = (user.failed_logins or 0) + 1
        if user.failed_logins >= max_failed:
            user.locked_until = _now() + timedelta(minutes=lockout_minutes)
            user.failed_logins = 0
        session.commit()  # the failure counter must survive the error path
        raise AuthError("Invalid credentials")
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = _now()
    session.flush()
    return user


# ── Token lifecycle ──────────────────────────────────────────────────────────
def issue_tokens(session: Session, user: User, settings, family_id: Optional[str] = None) -> dict:
    access, expires_in = crypto.create_access_token(
        user_id=user.id,
        token_version=user.token_version or 0,
        secret=settings.iam.jwt_secret.get_secret_value(),
        issuer=settings.iam.jwt_issuer,
        audience=settings.iam.jwt_audience,
        minutes=settings.iam.access_token_minutes,
    )
    refresh, refresh_hash = crypto.generate_refresh_token()
    session.add(
        RefreshToken(
            token_hash=refresh_hash,
            user_id=user.id,
            family_id=family_id or str(uuid.uuid4()),
            expires_at=_now() + timedelta(days=settings.iam.refresh_token_days),
        )
    )
    session.flush()
    return {"access_token": access, "token_type": "bearer", "expires_in": expires_in, "refresh_token": refresh}


def rotate_refresh_token(session: Session, refresh_token: str, settings) -> tuple[User, dict]:
    token_hash = crypto.sha256_hex(refresh_token)
    row = session.scalars(select(RefreshToken).where(RefreshToken.token_hash == token_hash)).first()
    if row is None:
        raise AuthError("Invalid refresh token")
    if row.revoked:
        # Reuse of a rotated token → likely theft. Revoke the whole family.
        for t in session.scalars(select(RefreshToken).where(RefreshToken.family_id == row.family_id)).all():
            t.revoked = True
        session.commit()  # persist the revocation even though the request fails
        raise AuthError("Refresh token reuse detected; session revoked")
    if _aware(row.expires_at) < _now():
        raise AuthError("Refresh token expired")
    user = load_user(session, row.user_id)
    if user is None or not user.is_active:
        raise AuthError("User is disabled", 403)
    row.revoked = True
    tokens = issue_tokens(session, user, settings, family_id=row.family_id)
    return user, tokens


def revoke_all_sessions(session: Session, user: User) -> None:
    user.token_version = (user.token_version or 0) + 1
    for t in session.scalars(select(RefreshToken).where(RefreshToken.user_id == user.id)).all():
        t.revoked = True
    session.flush()


def principal_from_access_token(session: Session, token: str, settings, ip: str = "") -> Principal:
    import jwt

    try:
        payload = crypto.decode_access_token(
            token,
            secret=settings.iam.jwt_secret.get_secret_value(),
            issuer=settings.iam.jwt_issuer,
            audience=settings.iam.jwt_audience,
        )
    except jwt.ExpiredSignatureError:
        raise AuthError("Token expired")
    except jwt.InvalidTokenError:
        raise AuthError("Invalid token")
    user = load_user(session, payload["sub"])
    if user is None:
        raise AuthError("Invalid token")
    if int(payload.get("ver", -1)) != int(user.token_version or 0):
        raise AuthError("Token revoked")
    return build_principal(session, user, "jwt", ip)


def principal_from_api_key(session: Session, key: str, ip: str = "") -> Principal:
    key_hash = crypto.sha256_hex(key)
    row = session.scalars(select(ApiKey).where(ApiKey.key_hash == key_hash)).first()
    if row is None or row.revoked:
        raise AuthError("Invalid API key")
    if row.expires_at and _aware(row.expires_at) < _now():
        raise AuthError("API key expired")
    user = load_user(session, row.user_id)
    if user is None:
        raise AuthError("Invalid API key")
    row.last_used_at = _now()
    session.flush()
    return build_principal(session, user, "api_key", ip)


# ── Audit ────────────────────────────────────────────────────────────────────
def audit(
    session: Session,
    *,
    action: str,
    decision: str,
    principal: Optional[Principal] = None,
    resource: str = "",
    reason: str = "",
    request_id: str = "",
    ip: str = "",
    user_agent: str = "",
    subscription_code: Optional[str] = None,
    details: Optional[dict] = None,
) -> None:
    try:
        session.add(
            AuditLog(
                request_id=request_id,
                user_id=principal.user_id if principal else None,
                user_code=principal.user_code if principal else None,
                subscription_code=subscription_code or (principal.primary_subscription if principal else None),
                action=action,
                resource=resource[:255],
                decision=decision,
                reason=redact_pii(reason)[:2000],
                ip=ip or (principal.ip if principal else ""),
                user_agent=(user_agent or "")[:255],
                details=details or {},
            )
        )
        session.flush()
    except Exception as e:  # audit must never break the request path
        logger.error(f"Audit write failed: {e}")


def write_audit(**kwargs) -> None:
    """Audit in its own transaction (used from middleware / deny paths)."""
    from src.iam.store import get_store

    try:
        with get_store().session() as s:
            audit(s, **kwargs)
    except Exception as e:
        logger.error(f"Audit write failed: {e}")
