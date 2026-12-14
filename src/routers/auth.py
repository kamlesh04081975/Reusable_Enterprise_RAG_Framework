"""Authentication endpoints: local login, OIDC SSO, refresh rotation, logout, API keys."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

import anyio
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from src.iam import crypto
from src.iam.deps import PrincipalDep
from src.iam.models import ApiKey, RefreshToken
from src.iam.oidc import STATE_COOKIE, get_oidc_client, provision_sso_user
from src.iam.service import (
    AuthError,
    audit,
    authenticate_password,
    build_principal,
    issue_tokens,
    load_user,
    revoke_all_sessions,
    rotate_refresh_token,
    write_audit,
)
from src.iam.store import get_store

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

REFRESH_COOKIE = "gsaral_refresh"


class LoginRequest(BaseModel):
    login: str = Field(..., min_length=1, max_length=255, description="User code (e.g. G001) or email")
    password: str = Field(..., min_length=1, max_length=256)
    mode: Literal["body", "cookie"] = Field("body", description="cookie = refresh token in HttpOnly cookie (browser UI)")


class RefreshRequest(BaseModel):
    refresh_token: Optional[str] = None


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., max_length=256)
    new_password: str = Field(..., min_length=12, max_length=256)


class ApiKeyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    expires_in_days: int = Field(90, ge=1, le=365)


def _settings(request: Request):
    return request.app.state.settings


def _cookie_secure(request: Request) -> bool:
    return _settings(request).environment != "development"


def _token_response(request: Request, tokens: dict, mode: str, principal_dict: dict) -> JSONResponse:
    body = {"access_token": tokens["access_token"], "token_type": "bearer", "expires_in": tokens["expires_in"], "user": principal_dict}
    if mode == "body":
        body["refresh_token"] = tokens["refresh_token"]
    resp = JSONResponse(body)
    if mode == "cookie":
        resp.set_cookie(
            REFRESH_COOKIE,
            tokens["refresh_token"],
            httponly=True,
            secure=_cookie_secure(request),
            samesite="strict",
            path="/api/v1/auth",
            max_age=_settings(request).iam.refresh_token_days * 86400,
        )
    return resp


@router.get("/providers")
async def providers(request: Request) -> dict:
    s = _settings(request)
    return {
        "local_login": s.iam.allow_local_login,
        "sso": {"enabled": s.oidc.enabled, "provider": s.oidc.provider_name, "login_url": "/api/v1/auth/sso/login"},
    }


@router.post("/login")
async def login(body: LoginRequest, request: Request):
    settings = _settings(request)
    if not settings.iam.allow_local_login:
        raise HTTPException(403, "Local login is disabled; use SSO")
    ip = request.client.host if request.client else ""

    def _do():
        with get_store().session() as s:
            try:
                user = authenticate_password(s, body.login, body.password, settings.iam.max_failed_logins, settings.iam.lockout_minutes)
            except AuthError as e:
                audit(s, action="auth.login", decision="deny", resource=body.login[:64], reason=str(e), ip=ip)
                s.commit()
                raise
            principal = build_principal(s, user, "password", ip)
            tokens = issue_tokens(s, user, settings)
            audit(s, action="auth.login", decision="allow", principal=principal, ip=ip)
            return tokens, principal.to_public_dict()

    try:
        tokens, pdict = await anyio.to_thread.run_sync(_do)
    except AuthError as e:
        raise HTTPException(e.status_code, str(e))
    return _token_response(request, tokens, body.mode, pdict)


@router.post("/refresh")
async def refresh(request: Request, body: Optional[RefreshRequest] = None):
    settings = _settings(request)
    token = (body.refresh_token if body else None) or request.cookies.get(REFRESH_COOKIE)
    mode = "body" if body and body.refresh_token else "cookie"
    if not token:
        raise HTTPException(401, "No refresh token")
    if mode == "cookie" and request.headers.get("x-requested-with") != "gsaral-ui":
        # CSRF defence for cookie-based refresh (SameSite=strict is the first line)
        raise HTTPException(403, "Missing anti-CSRF header")
    ip = request.client.host if request.client else ""

    def _do():
        with get_store().session() as s:
            user, tokens = rotate_refresh_token(s, token, settings)
            return tokens, build_principal(s, user, "password", ip).to_public_dict()

    try:
        tokens, pdict = await anyio.to_thread.run_sync(_do)
    except AuthError as e:
        resp = JSONResponse({"detail": str(e)}, status_code=e.status_code)
        resp.delete_cookie(REFRESH_COOKIE, path="/api/v1/auth")
        return resp
    return _token_response(request, tokens, mode, pdict)


@router.post("/logout")
async def logout(request: Request, body: Optional[RefreshRequest] = None):
    token = (body.refresh_token if body else None) or request.cookies.get(REFRESH_COOKIE)
    if token:
        def _do():
            with get_store().session() as s:
                row = s.scalars(select(RefreshToken).where(RefreshToken.token_hash == crypto.sha256_hex(token))).first()
                if row:
                    for t in s.scalars(select(RefreshToken).where(RefreshToken.family_id == row.family_id)).all():
                        t.revoked = True

        await anyio.to_thread.run_sync(_do)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(REFRESH_COOKIE, path="/api/v1/auth")
    return resp


@router.get("/me")
async def me(principal: PrincipalDep) -> dict:
    return principal.to_public_dict()


@router.post("/change-password")
async def change_password(body: ChangePasswordRequest, principal: PrincipalDep, request: Request) -> dict:
    errors = crypto.password_policy_errors(body.new_password)
    if errors:
        raise HTTPException(422, "Password must contain " + ", ".join(errors))
    if body.new_password == body.current_password:
        raise HTTPException(422, "New password must differ from the current one")
    settings = _settings(request)

    def _do():
        with get_store().session() as s:
            user = load_user(s, principal.user_id)
            if user is None or user.auth_provider != "local":
                raise HTTPException(400, "Password is managed by your SSO provider")
            if not crypto.verify_password(body.current_password, user.password_hash):
                audit(s, action="auth.change_password", decision="deny", principal=principal, reason="wrong current password")
                s.commit()
                raise HTTPException(401, "Current password is incorrect")
            user.password_hash = crypto.hash_password(body.new_password)
            user.must_change_password = False
            revoke_all_sessions(s, user)  # every other session must log in again
            tokens = issue_tokens(s, user, settings)
            audit(s, action="auth.change_password", decision="allow", principal=principal)
            return tokens

    tokens = await anyio.to_thread.run_sync(_do)
    return {"ok": True, "access_token": tokens["access_token"], "expires_in": tokens["expires_in"], "refresh_token": tokens["refresh_token"]}


# ── SSO ──────────────────────────────────────────────────────────────────────
@router.get("/sso/login")
async def sso_login(request: Request):
    client = get_oidc_client(_settings(request))
    if client is None:
        raise HTTPException(404, "SSO is not enabled")
    url, cookie = await anyio.to_thread.run_sync(client.authorization_redirect)
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie(STATE_COOKIE, cookie, httponly=True, secure=_cookie_secure(request), samesite="lax", max_age=600, path="/api/v1/auth/sso")
    return resp


@router.get("/sso/callback")
async def sso_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    settings = _settings(request)
    client = get_oidc_client(settings)
    if client is None:
        raise HTTPException(404, "SSO is not enabled")
    if error or not code:
        return RedirectResponse("/admin/#/login?error=sso_cancelled", status_code=302)
    ip = request.client.host if request.client else ""
    cookie_value = request.cookies.get(STATE_COOKIE)

    def _do():
        claims = client.exchange_code(code, state, cookie_value)
        with get_store().session() as s:
            user = provision_sso_user(s, claims, settings)
            principal = build_principal(s, user, "oidc", ip)
            user.last_login_at = datetime.now(timezone.utc)
            tokens = issue_tokens(s, user, settings)
            audit(s, action="auth.sso_login", decision="allow", principal=principal, ip=ip, details={"idp": settings.oidc.provider_name})
            return tokens

    try:
        tokens = await anyio.to_thread.run_sync(_do)
    except AuthError as e:
        write_audit(action="auth.sso_login", decision="deny", reason=str(e), ip=ip)
        return RedirectResponse("/admin/#/login?error=sso_failed", status_code=302)
    resp = RedirectResponse("/admin/#/", status_code=302)
    resp.delete_cookie(STATE_COOKIE, path="/api/v1/auth/sso")
    resp.set_cookie(
        REFRESH_COOKIE, tokens["refresh_token"], httponly=True, secure=_cookie_secure(request),
        samesite="strict", path="/api/v1/auth", max_age=settings.iam.refresh_token_days * 86400,
    )
    return resp


# ── API keys (machine access, inherits the owner's entitlements) ────────────
@router.get("/api-keys")
async def list_api_keys(principal: PrincipalDep) -> list[dict]:
    with get_store().session() as s:
        rows = s.scalars(select(ApiKey).where(ApiKey.user_id == principal.user_id)).all()
        return [
            {"id": r.id, "name": r.name, "display": r.display, "revoked": r.revoked,
             "expires_at": r.expires_at.isoformat() if r.expires_at else None,
             "last_used_at": r.last_used_at.isoformat() if r.last_used_at else None}
            for r in rows
        ]


@router.post("/api-keys")
async def create_api_key(body: ApiKeyCreate, principal: PrincipalDep) -> dict:
    if principal.auth_method == "api_key":
        raise HTTPException(403, "API keys cannot mint further API keys")
    key, key_hash, display = crypto.generate_api_key()
    with get_store().session() as s:
        s.add(ApiKey(name=body.name, key_hash=key_hash, display=display, user_id=principal.user_id,
                     expires_at=datetime.now(timezone.utc) + timedelta(days=body.expires_in_days)))
        audit(s, action="auth.api_key_create", decision="allow", principal=principal, resource=body.name)
    return {"api_key": key, "display": display, "note": "Store this key now; it cannot be shown again."}


@router.delete("/api-keys/{key_id}")
async def revoke_api_key(key_id: str, principal: PrincipalDep) -> dict:
    with get_store().session() as s:
        row = s.get(ApiKey, key_id)
        if row is None or (row.user_id != principal.user_id and not principal.is_main_admin):
            raise HTTPException(404, "API key not found")
        row.revoked = True
        audit(s, action="auth.api_key_revoke", decision="allow", principal=principal, resource=key_id)
    return {"ok": True}

