"""Zero-trust gateway middleware (pure ASGI, streaming-safe).

For every HTTP request:
  1. Assign/propagate an X-Request-ID.
  2. Reject oversized bodies (Content-Length) — OWASP API4 resource consumption.
  3. Authenticate (first-party JWT, API key, or IdP access token). Default-deny: every path that is
     not on the explicit public allow-list requires an authenticated, active user. This also
     protects mounted sub-apps such as /mcp that have no FastAPI dependencies of their own.
  4. Publish the Principal on a context variable for search trimming / FinOps / audit.
  5. Rate-limit per user (limit from the user's subscription) or per IP for anonymous paths.
  6. Add security headers (CSP, HSTS, frame, nosniff, referrer, permissions policy).
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Optional

import anyio
from src.iam.principal import Principal, reset_current_principal, set_current_principal
from src.iam.service import AuthError, build_principal, principal_from_access_token, principal_from_api_key, write_audit
from src.iam.store import get_store
from src.security.ratelimit import get_rate_limiter

logger = logging.getLogger(__name__)

PUBLIC_EXACT = {
    "/api/v1/health",
    "/api/v1/ping",
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/api/v1/auth/providers",
    "/api/v1/auth/sso/login",
    "/api/v1/auth/sso/callback",
    "/api/v1/auth/logout",
    "/favicon.ico",
    "/.well-known/agent.json",
    "/",
}
PUBLIC_PREFIXES = ("/admin", "/ui-static/")
DOCS_PATHS = {"/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"}
# Reachable while a local user still has to change the seeded password.
PASSWORD_CHANGE_ALLOWED = {"/api/v1/auth/me", "/api/v1/auth/change-password", "/api/v1/auth/logout"}
ANON_RATE_LIMIT_PER_MIN = 30

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
)
DOCS_CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "frame-ancestors 'none'"
)


def _client_ip(scope, trust_forwarded_for: bool = False) -> str:
    # X-Forwarded-For is client-controlled; only honour it behind a trusted ingress/proxy.
    headers = dict(scope.get("headers") or [])
    fwd = headers.get(b"x-forwarded-for")
    if fwd and trust_forwarded_for:
        return fwd.decode().split(",")[0].strip()
    client = scope.get("client")
    return client[0] if client else ""


def _extract_credential(headers: dict[bytes, bytes]) -> tuple[Optional[str], Optional[str]]:
    """Return (kind, value) where kind ∈ {bearer, api_key}."""
    api_key = headers.get(b"x-api-key")
    if api_key:
        return "api_key", api_key.decode()
    auth = headers.get(b"authorization", b"").decode()
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        from src.iam.crypto import API_KEY_PREFIX

        return ("api_key" if token.startswith(API_KEY_PREFIX) else "bearer"), token
    return None, None


def resolve_principal_sync(settings, kind: str, value: str, ip: str) -> Principal:
    store = get_store()
    with store.session() as s:
        if kind == "api_key":
            return principal_from_api_key(s, value, ip)
        try:
            return principal_from_access_token(s, value, settings, ip)
        except AuthError as first_error:
            if not (settings.oidc.enabled and settings.oidc.accept_idp_access_tokens):
                raise
            from sqlalchemy import select
            from src.iam.models import User
            from src.iam.oidc import get_oidc_client, provision_sso_user

            try:
                claims = get_oidc_client(settings).validate_access_token(value)
            except AuthError:
                raise first_error
            user = s.scalars(
                select(User).where(User.external_subject == claims["sub"], User.auth_provider == "oidc")
            ).first()
            if user is None:
                user = provision_sso_user(s, claims, settings)
            return build_principal(s, user, "oidc", ip)


class ZeroTrustGateway:
    def __init__(self, app, settings):
        self.app = app
        self.settings = settings

    def _is_public(self, path: str) -> bool:
        if path in PUBLIC_EXACT or path.startswith(PUBLIC_PREFIXES):
            return True
        if path in DOCS_PATHS and self.settings.iam.expose_docs:
            return True
        return False

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        start = time.perf_counter()
        headers = dict(scope.get("headers") or [])
        request_id = (headers.get(b"x-request-id") or b"").decode()[:64] or uuid.uuid4().hex
        scope.setdefault("state", {})
        scope["state"]["request_id"] = request_id
        path = scope.get("path", "")
        ip = _client_ip(scope, self.settings.security.trust_forwarded_for)
        is_docs = path in DOCS_PATHS

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                h = list(message.get("headers") or [])
                h += [
                    (b"x-request-id", request_id.encode()),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    (b"cross-origin-opener-policy", b"same-origin"),
                    (b"content-security-policy", (DOCS_CSP if is_docs else CSP).encode()),
                ]
                if path.startswith("/api/"):
                    h.append((b"cache-control", b"no-store"))
                if self.settings.security.hsts_enabled:
                    h.append((b"strict-transport-security", b"max-age=63072000; includeSubDomains"))
                message["headers"] = h
            await send(message)

        async def deny(status: int, detail: str, extra_headers: list | None = None):
            body = json.dumps({"detail": detail, "request_id": request_id}).encode()
            await send_with_headers(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [(b"content-type", b"application/json")] + (extra_headers or []),
                }
            )
            await send({"type": "http.response.body", "body": body})

        # 1. Body size guard
        try:
            content_length = int(headers.get(b"content-length", b"0") or 0)
        except ValueError:
            content_length = 0
        if content_length > self.settings.security.max_request_bytes:
            return await deny(413, "Request body too large")

        # 2. Authentication
        principal: Optional[Principal] = None
        kind, value = _extract_credential(headers)
        auth_error: Optional[AuthError] = None
        if kind and value:
            try:
                principal = await anyio.to_thread.run_sync(resolve_principal_sync, self.settings, kind, value, ip)
            except AuthError as e:
                auth_error = e
            except Exception as e:
                logger.error(f"Authentication backend error: {e}")
                return await deny(503, "Authentication service unavailable")

        # CORS pre-flight carries no credentials by design; CORSMiddleware answers it.
        public = self._is_public(path) or scope.get("method") == "OPTIONS"
        if not public:
            if principal is None:
                if auth_error is not None:
                    await anyio.to_thread.run_sync(
                        lambda: write_audit(action="auth.reject", decision="deny", resource=path, reason=str(auth_error), request_id=request_id, ip=ip)
                    )
                    return await deny(auth_error.status_code, str(auth_error), [(b"www-authenticate", b"Bearer")])
                if not self.settings.iam.allow_anonymous:
                    return await deny(401, "Authentication required", [(b"www-authenticate", b"Bearer")])
            elif principal.must_change_password and path not in PASSWORD_CHANGE_ALLOWED:
                return await deny(403, "Password change required before using the platform")

        # 3. Rate limiting
        if self.settings.security.rate_limit_enabled:
            limiter = get_rate_limiter()
            if principal is not None:
                sub = principal.subscriptions.get(principal.primary_subscription or "")
                limit = 0 if principal.is_main_admin else (sub.rate_limit_per_minute if sub else 30)
                key = f"user:{principal.user_id}"
            else:
                limit, key = ANON_RATE_LIMIT_PER_MIN, f"ip:{ip}"
            allowed, _ = await anyio.to_thread.run_sync(limiter.hit, key, limit, 60)
            if not allowed:
                return await deny(429, "Rate limit exceeded for your subscription", [(b"retry-after", b"60")])

        scope["state"]["principal"] = principal
        token = set_current_principal(principal)
        try:
            if principal is not None and path.startswith(self.settings.mcp.path) and self.settings.finops.enabled:
                # MCP tools have no FastAPI dependencies: meter + budget-gate them here.
                from fastapi import HTTPException
                from src.finops.service import metered_request

                try:
                    async with metered_request(principal, "mcp", self.settings, request_id):
                        await self.app(scope, receive, send_with_headers)
                except HTTPException as e:
                    return await deny(e.status_code, str(e.detail))
            else:
                await self.app(scope, receive, send_with_headers)
        finally:
            reset_current_principal(token)
            elapsed = (time.perf_counter() - start) * 1000
            logger.info(
                "request_id=%s user=%s method=%s path=%s ms=%.0f",
                request_id,
                principal.user_code if principal else "-",
                scope.get("method"),
                path,
                elapsed,
            )
