"""Credential primitives: password hashing, first-party JWTs, API keys, refresh tokens, PKCE.

* Passwords: scrypt (stdlib, memory-hard) with per-password salt; constant-time verify.
* Access tokens: short-lived HS256 JWT carrying only identifiers (sub, ver, sid) — permissions are
  re-resolved from the database on every request (zero trust: a revoked user loses access at once).
* API keys / refresh tokens: random secrets; only SHA-256 hashes are stored.
* PKCE: RFC 7636 S256, used by the OIDC SSO flow.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

API_KEY_PREFIX = "gsk_"
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1


# ── Passwords ────────────────────────────────────────────────────────────────
def hash_password(password: str) -> str:
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return "scrypt$%d$%d$%d$%s$%s" % (
        _SCRYPT_N,
        _SCRYPT_R,
        _SCRYPT_P,
        base64.b64encode(salt).decode(),
        base64.b64encode(digest).decode(),
    )


def verify_password(password: str, stored: str | None) -> bool:
    if not stored or not password:
        # Burn comparable time to blunt user-enumeration timing attacks.
        hashlib.scrypt(b"x", salt=b"0" * 16, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
        return False
    try:
        scheme, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt_b64), n=int(n), r=int(r), p=int(p), dklen=32
        )
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except Exception:
        return False


def password_policy_errors(password: str) -> list[str]:
    errors = []
    if len(password) < 12:
        errors.append("at least 12 characters")
    if not any(c.islower() for c in password):
        errors.append("a lowercase letter")
    if not any(c.isupper() for c in password):
        errors.append("an uppercase letter")
    if not any(c.isdigit() for c in password):
        errors.append("a digit")
    if not any(not c.isalnum() for c in password):
        errors.append("a symbol")
    return errors


def generate_password() -> str:
    # Satisfies the policy above.
    return secrets.token_urlsafe(12) + "Aa1!"


# ── JWT access tokens ────────────────────────────────────────────────────────
def create_access_token(
    *, user_id: str, token_version: int, secret: str, issuer: str, audience: str, minutes: int, extra: dict | None = None
) -> tuple[str, int]:
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=minutes)
    payload: dict[str, Any] = {
        "sub": user_id,
        "ver": token_version,
        "iss": issuer,
        "aud": audience,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": str(uuid.uuid4()),
        "typ": "access",
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, secret, algorithm="HS256"), minutes * 60


def decode_access_token(token: str, *, secret: str, issuer: str, audience: str) -> dict:
    # Explicit algorithm allow-list prevents alg=none / key-confusion attacks.
    payload = jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        issuer=issuer,
        audience=audience,
        options={"require": ["exp", "iat", "sub", "iss", "aud"]},
    )
    if payload.get("typ") != "access":
        raise jwt.InvalidTokenError("wrong token type")
    return payload


# ── Opaque secrets (API keys, refresh tokens) ────────────────────────────────
def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext_key, sha256_hash, display). Plaintext is shown once and never stored."""
    key = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return key, sha256_hex(key), f"{API_KEY_PREFIX}{key[len(API_KEY_PREFIX):][:4]}…{key[-4:]}"


def generate_refresh_token() -> tuple[str, str]:
    token = secrets.token_urlsafe(48)
    return token, sha256_hex(token)


# ── PKCE (RFC 7636) ───────────────────────────────────────────────────────────
def compute_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    return verifier, compute_s256_challenge(verifier)


def sign_state(data: str, secret: str) -> str:
    mac = hmac.new(secret.encode(), data.encode(), hashlib.sha256).hexdigest()
    return f"{data}.{mac}"


def verify_signed_state(signed: str, secret: str) -> str | None:
    if "." not in signed:
        return None
    data, mac = signed.rsplit(".", 1)
    expected = hmac.new(secret.encode(), data.encode(), hashlib.sha256).hexdigest()
    return data if hmac.compare_digest(mac, expected) else None
