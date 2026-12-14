"""OpenID Connect SSO (Authorization Code + PKCE).

Works with any standards-compliant IdP: Keycloak (shipped in the local compose profile),
Microsoft Entra ID, Okta, Auth0, AWS Cognito, Google Workspace.

Flow:
  /auth/sso/login     → redirect to IdP with state + nonce + PKCE S256 challenge
                        (state/nonce/verifier kept in a short-lived signed, HttpOnly cookie)
  /auth/sso/callback  → verify state, exchange code (with code_verifier), validate ID token
                        signature (JWKS), issuer, audience, nonce, expiry → provision/link the
                        local user → sync IdP groups → issue first-party tokens.

Group mapping: a local Group with ``external_group_name`` set is *owned* by the IdP — membership is
added/removed on every SSO login from the ``groups`` claim. Local-only groups are untouched.
Converting a dummy user (e.g. G002) into a real one: set its email to the person's corporate email
and auth_provider='oidc'; the first SSO login links by verified email.
"""

from __future__ import annotations

import logging
import secrets
import time
from typing import Any, Optional
from urllib.parse import urlencode

import httpx
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload
from src.iam import crypto
from src.iam.models import Group, User
from src.iam.service import AuthError

logger = logging.getLogger(__name__)

STATE_COOKIE = "gsaral_sso_state"


class OIDCClient:
    def __init__(self, settings):
        self.settings = settings
        self.cfg = settings.oidc
        self._discovery: Optional[dict] = None
        self._discovery_ts = 0.0
        self._jwks: Optional[jwt.PyJWKClient] = None

    # ── Discovery / keys ────────────────────────────────────────────────────
    def discovery(self) -> dict:
        if self._discovery and time.time() - self._discovery_ts < 3600:
            return self._discovery
        url = self.cfg.internal_discovery_url or self.cfg.issuer.rstrip("/") + "/.well-known/openid-configuration"
        resp = httpx.get(url, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        if data.get("issuer", "").rstrip("/") != self.cfg.issuer.rstrip("/"):
            raise AuthError("OIDC discovery issuer mismatch", 500)
        self._discovery, self._discovery_ts = data, time.time()
        return data

    def _internal(self, url: str) -> str:
        """Rewrite browser-facing IdP URLs to the in-cluster host when configured."""
        if self.cfg.internal_discovery_url:
            public_base = self.cfg.issuer.split("/realms/")[0] if "/realms/" in self.cfg.issuer else self.cfg.issuer
            internal_base = self.cfg.internal_discovery_url.split("/realms/")[0]
            if public_base and internal_base and url.startswith(public_base):
                return internal_base + url[len(public_base):]
        return url

    def jwks_client(self) -> jwt.PyJWKClient:
        if self._jwks is None:
            self._jwks = jwt.PyJWKClient(self._internal(self.discovery()["jwks_uri"]), cache_keys=True, lifespan=3600)
        return self._jwks

    # ── Step 1: authorization redirect ──────────────────────────────────────
    def authorization_redirect(self) -> tuple[str, str]:
        """Return (authorization_url, signed_state_cookie_value)."""
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier, challenge = crypto.generate_pkce_pair()
        params = {
            "response_type": "code",
            "client_id": self.cfg.client_id,
            "redirect_uri": self.cfg.redirect_uri,
            "scope": self.cfg.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        url = f"{self.discovery()['authorization_endpoint']}?{urlencode(params)}"
        cookie = jwt.encode(
            {"state": state, "nonce": nonce, "verifier": verifier, "exp": int(time.time()) + 600},
            self.settings.iam.jwt_secret.get_secret_value(),
            algorithm="HS256",
        )
        return url, cookie

    # ── Step 2: callback ────────────────────────────────────────────────────
    def exchange_code(self, code: str, state: str, cookie_value: Optional[str]) -> dict:
        if not cookie_value:
            raise AuthError("Missing SSO state (cookie expired?)", 400)
        try:
            saved = jwt.decode(cookie_value, self.settings.iam.jwt_secret.get_secret_value(), algorithms=["HS256"])
        except jwt.InvalidTokenError:
            raise AuthError("Invalid SSO state", 400)
        if not secrets.compare_digest(saved.get("state", ""), state or ""):
            raise AuthError("SSO state mismatch (possible CSRF)", 400)

        token_endpoint = self._internal(self.discovery()["token_endpoint"])
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.cfg.redirect_uri,
            "client_id": self.cfg.client_id,
            "code_verifier": saved["verifier"],
        }
        secret = self.cfg.client_secret.get_secret_value()
        if secret:
            data["client_secret"] = secret
        resp = httpx.post(token_endpoint, data=data, timeout=15)
        if resp.status_code != 200:
            logger.warning(f"OIDC token exchange failed: HTTP {resp.status_code}")
            raise AuthError("SSO token exchange failed", 401)
        tokens = resp.json()
        claims = self.validate_id_token(tokens.get("id_token", ""), nonce=saved["nonce"])
        # Some IdPs only put groups in the access token (Keycloak mapper config dependent).
        if self.cfg.groups_claim not in claims and tokens.get("access_token"):
            try:
                at = self.validate_access_token(tokens["access_token"])
                if self.cfg.groups_claim in at:
                    claims[self.cfg.groups_claim] = at[self.cfg.groups_claim]
            except AuthError:
                pass
        return claims

    def validate_id_token(self, id_token: str, nonce: Optional[str]) -> dict:
        if not id_token:
            raise AuthError("IdP returned no id_token", 401)
        try:
            key = self.jwks_client().get_signing_key_from_jwt(id_token)
            claims = jwt.decode(
                id_token,
                key.key,
                algorithms=["RS256", "RS384", "RS512", "ES256", "PS256"],
                audience=self.cfg.client_id,
                issuer=self.cfg.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.InvalidTokenError as e:
            raise AuthError(f"Invalid ID token: {e}", 401)
        if nonce is not None and not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise AuthError("ID token nonce mismatch", 401)
        return claims

    def validate_access_token(self, token: str) -> dict:
        """Validate an IdP-issued access token presented as a Bearer token."""
        try:
            key = self.jwks_client().get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256", "RS384", "RS512", "ES256", "PS256"],
                issuer=self.cfg.issuer,
                options={"verify_aud": False, "require": ["exp", "iss", "sub"]},
            )
        except jwt.InvalidTokenError as e:
            raise AuthError(f"Invalid IdP token: {e}", 401)
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud] if aud else []
        if self.cfg.client_id not in auds and claims.get("azp") != self.cfg.client_id:
            raise AuthError("IdP token not issued for this application", 401)
        return claims


def _claim(claims: dict, path: str) -> Any:
    node: Any = claims
    for part in path.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    return node


def provision_sso_user(session: Session, claims: dict, settings) -> User:
    cfg = settings.oidc
    subject = claims.get("sub")
    email = (claims.get("email") or "").lower() or None
    email_verified = claims.get("email_verified", True)

    if email and cfg.allowed_email_domains:
        allowed = [d.strip().lower() for d in cfg.allowed_email_domains.split(",") if d.strip()]
        if email.split("@")[-1] not in allowed:
            raise AuthError("Email domain not allowed for SSO", 403)

    q = select(User).options(selectinload(User.groups).selectinload(Group.roles))
    user = session.scalars(q.where(User.external_subject == subject, User.auth_provider == "oidc")).first()
    if user is None and email and email_verified:
        user = session.scalars(q.where(User.email == email)).first()
        if user is not None and (user.auth_provider != "oidc" or user.external_subject):
            # Only accounts an admin explicitly converted to SSO (auth_provider='oidc', not yet linked)
            # may be claimed by email. Prevents IdP-side email spoofing from hijacking local accounts.
            raise AuthError("Account exists but is not enabled for SSO; ask an admin to convert it", 403)
        if user is not None:
            # Link: converted dummy account becomes a real SSO account.
            user.external_subject = subject
            user.password_hash = None
            user.must_change_password = False
            user.is_dummy = False
    if user is None:
        if not cfg.jit_provisioning:
            raise AuthError("No account provisioned for this SSO identity", 403)
        code = "U" + secrets.token_hex(3).upper()
        user = User(
            user_code=code,
            email=email,
            display_name=claims.get("name") or email or code,
            auth_provider="oidc",
            external_subject=subject,
            must_change_password=False,
            attributes={},
        )
        session.add(user)
        session.flush()
    if not user.is_active:
        raise AuthError("User is disabled", 403)

    # Sync IdP-owned group memberships
    claimed = _claim(claims, cfg.groups_claim) or []
    claimed = {str(g).strip("/").split("/")[-1] for g in claimed}  # Keycloak returns "/GoldenUser" paths
    managed = session.scalars(select(Group).where(Group.external_group_name.is_not(None))).all()
    current = {g.id for g in user.groups}
    for group in managed:
        if group.external_group_name in claimed and group.id not in current:
            user.groups.append(group)
        elif group.external_group_name not in claimed and group.id in current:
            user.groups.remove(group)

    # Optional ABAC attributes from IdP claims
    attrs = dict(user.attributes or {})
    for key in ("department", "clearance", "region"):
        if claims.get(key) is not None:
            attrs[key] = claims[key]
    user.attributes = attrs
    if claims.get("name"):
        user.display_name = claims["name"]
    session.flush()
    return user


_client: Optional[OIDCClient] = None


def get_oidc_client(settings) -> Optional[OIDCClient]:
    global _client
    if not settings.oidc.enabled:
        return None
    if _client is None:
        _client = OIDCClient(settings)
    return _client
