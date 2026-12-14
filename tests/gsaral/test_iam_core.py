"""Unit tests: crypto, permissions, ABAC, principal resolution, document access filter."""

import jwt
import pytest
from sqlalchemy import select
from src.iam import crypto
from src.iam.abac import ABACEngine, register_operator
from src.iam.access_filter import MATCH_NOTHING, build_access_filter
from src.iam.models import User
from src.iam.permissions import Permission, expand_permissions
from src.iam.service import build_principal, find_user_by_login


def principal_for(store, code):
    with store.session() as s:
        return build_principal(s, find_user_by_login(s, code), "test")


# ── crypto ──────────────────────────────────────────────────────────────────
def test_password_hash_roundtrip_and_reject():
    h = crypto.hash_password("Correct-Horse-1!")
    assert crypto.verify_password("Correct-Horse-1!", h)
    assert not crypto.verify_password("wrong", h)
    assert not crypto.verify_password("x", None)


def test_password_policy():
    assert crypto.password_policy_errors("short") != []
    assert crypto.password_policy_errors("Str0ng!Passw0rd#") == []


def test_jwt_rejects_alg_none_and_wrong_audience():
    token, _ = crypto.create_access_token(user_id="u1", token_version=0, secret="s" * 40, issuer="i", audience="a", minutes=5)
    assert crypto.decode_access_token(token, secret="s" * 40, issuer="i", audience="a")["sub"] == "u1"
    forged = jwt.encode({"sub": "u1", "iss": "i", "aud": "a", "exp": 9999999999, "iat": 1, "typ": "access"}, key=None, algorithm="none")
    with pytest.raises(jwt.InvalidTokenError):
        crypto.decode_access_token(forged, secret="s" * 40, issuer="i", audience="a")
    with pytest.raises(jwt.InvalidTokenError):
        crypto.decode_access_token(token, secret="s" * 40, issuer="i", audience="other")


def test_api_key_and_pkce():
    key, h, display = crypto.generate_api_key()
    assert key.startswith("gsk_") and crypto.sha256_hex(key) == h and key not in display
    verifier, challenge = crypto.generate_pkce_pair()
    assert crypto.compute_s256_challenge(verifier) == challenge


# ── permissions ─────────────────────────────────────────────────────────────
def test_permission_implication():
    perms = expand_permissions({"query:agentic"})
    assert {"query:ask", "query:search", "feedback:write"} <= perms
    assert expand_permissions({"platform:admin"}) >= {p.value for p in Permission}


# ── principal / tiers ───────────────────────────────────────────────────────
def test_tier_visibility_with_inheritance(store):
    assert principal_for(store, "G002").visible_subscriptions == ["BRONZE", "GOLD", "SILVER"]
    assert principal_for(store, "S002").visible_subscriptions == ["BRONZE", "SILVER"]
    assert principal_for(store, "B002").visible_subscriptions == ["BRONZE"]
    m = principal_for(store, "M001")
    assert m.is_main_admin and m.has(Permission.PLATFORM_MANAGE_SUBSCRIPTIONS)


def test_scoped_permissions(store):
    g1 = principal_for(store, "G001")
    assert g1.has(Permission.INGEST_UPLOAD, "GOLD")
    assert not g1.has(Permission.INGEST_UPLOAD, "SILVER")
    assert not g1.has(Permission.PLATFORM_MANAGE_SUBSCRIPTIONS)
    b2 = principal_for(store, "B002")
    assert not b2.has(Permission.QUERY_AGENTIC)
    assert b2.has(Permission.QUERY_ASK, "BRONZE")


def test_inactive_subscription_drops_grants(store):
    from src.iam.models import Subscription

    with store.session() as s:
        s.scalars(select(Subscription).where(Subscription.code == "SILVER")).first().is_active = False
    s2 = principal_for(store, "S002")
    assert s2.visible_subscriptions == [] and not s2.has(Permission.QUERY_ASK)


def test_disabled_user_rejected(store):
    from src.iam.service import AuthError

    with store.session() as s:
        s.scalars(select(User).where(User.user_code == "G003")).first().is_active = False
    with pytest.raises(AuthError):
        principal_for(store, "G003")


# ── access filter ───────────────────────────────────────────────────────────
def test_access_filter_fail_closed_and_contents(store):
    assert build_access_filter(None) == MATCH_NOTHING
    f = build_access_filter(principal_for(store, "S002"))
    text = str(f)
    assert "'SILVER'" in text and "'BRONZE'" in text and "'GOLD'" not in text
    assert "group:SilverUser" in text and "user:S002" in text
    # SILVER max_classification=2 but S002 clearance=internal(1) → lte 1
    assert "'lte': 1" in text


# ── ABAC ────────────────────────────────────────────────────────────────────
def test_abac_deny_and_require(store):
    engine = ABACEngine.from_dict(
        {
            "policies": [
                {"id": "no-night", "effect": "require", "actions": ["ingest:*"], "when": {"all": [{"attr": "env.hour_ist", "op": "between", "value": [9, 18]}]}},
                {"id": "dept", "effect": "deny", "actions": ["query:*"], "when": {"all": [{"attr": "subject.attributes.department", "op": "eq", "value": "Risk"}]}},
            ]
        }
    )
    g3 = principal_for(store, "G003")  # department Risk
    assert not engine.evaluate(g3, "query:ask").allowed
    assert engine.evaluate(principal_for(store, "G002"), "query:ask").allowed
    assert not engine.evaluate(g3, "ingest:upload", env={"hour_ist": 23}).allowed
    assert engine.evaluate(g3, "ingest:upload", env={"hour_ist": 10}).allowed


def test_abac_custom_operator_and_cidr(store):
    register_operator("startswith", lambda a, e: isinstance(a, str) and a.startswith(e))
    engine = ABACEngine.from_dict(
        {"policies": [
            {"id": "g-only", "effect": "require", "actions": ["*"], "when": {"all": [{"attr": "subject.user_code", "op": "startswith", "value": "G"}]}},
            {"id": "net", "effect": "require", "actions": ["sub:*"], "when": {"any": [{"attr": "env.ip", "op": "cidr", "value": ["10.0.0.0/8"]}]}},
        ]}
    )
    assert engine.evaluate(principal_for(store, "G002"), "query:ask").allowed
    assert not engine.evaluate(principal_for(store, "S002"), "query:ask").allowed
    assert not engine.evaluate(principal_for(store, "G001"), "sub:manage_users", env={"ip": "8.8.8.8"}).allowed
    assert engine.evaluate(principal_for(store, "G001"), "sub:manage_users", env={"ip": "10.1.2.3"}).allowed


def test_abac_rejects_unknown_operator():
    with pytest.raises(ValueError):
        ABACEngine.from_dict({"policies": [{"id": "x", "effect": "deny", "actions": ["*"], "when": {"all": [{"attr": "a", "op": "nope"}]}}]})


def test_seed_is_idempotent(store, settings):
    from src.iam.seed import seed_from_file

    with store.session() as s:
        result = seed_from_file(s, settings.iam.seed_file, "Seed@Password123")
    assert sum(result["created"].values()) == 0
