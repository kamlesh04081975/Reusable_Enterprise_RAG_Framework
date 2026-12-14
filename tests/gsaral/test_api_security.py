"""Zero-trust gateway, authentication lifecycle and OWASP-style checks."""

from tests.gsaral.conftest import NEW_PASSWORD, PASSWORD, login


def test_default_deny_without_credentials(client):
    assert client.post("/api/v1/ask", json={"query": "hi"}).status_code == 401
    assert client.get("/api/v1/admin/users").status_code == 401
    assert client.get("/api/v1/health").status_code == 200  # explicit allow-list


def test_security_headers(client):
    r = client.get("/api/v1/health")
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-request-id"]


def test_garbage_and_forged_tokens_rejected(client):
    import jwt

    forged = jwt.encode({"sub": "x", "typ": "access"}, "not-the-secret", algorithm="HS256")
    for token in ("garbage", forged):
        r = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401


def test_forced_password_change_blocks_data_plane(client):
    r = client.post("/api/v1/auth/login", json={"login": "G002", "password": PASSWORD})
    token = r.json()["access_token"]
    assert r.json()["user"]["must_change_password"] is True
    h = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/v1/hybrid-search/", headers=h, json={"query": "x"}).status_code == 403
    assert client.get("/api/v1/auth/me", headers=h).status_code == 200


def test_weak_new_password_rejected(client):
    token = client.post("/api/v1/auth/login", json={"login": "G002", "password": PASSWORD}).json()["access_token"]
    r = client.post("/api/v1/auth/change-password", headers={"Authorization": f"Bearer {token}"},
                    json={"current_password": PASSWORD, "new_password": "alllowercase123"})
    assert r.status_code == 422


def test_login_lockout_after_failures(client):
    for _ in range(5):
        assert client.post("/api/v1/auth/login", json={"login": "S003", "password": "wrong-password"}).status_code == 401
    r = client.post("/api/v1/auth/login", json={"login": "S003", "password": PASSWORD})
    assert r.status_code == 423


def test_unknown_user_same_error_as_wrong_password(client):
    a = client.post("/api/v1/auth/login", json={"login": "ZZ999", "password": "whatever"})
    b = client.post("/api/v1/auth/login", json={"login": "B003", "password": "whatever"})
    assert a.status_code == b.status_code == 401 and a.json()["detail"] == b.json()["detail"]


def test_disable_user_revokes_live_token(client):
    admin = login(client, "M001")
    user = login(client, "B003")
    assert client.get("/api/v1/auth/me", headers=user).status_code == 200
    assert client.patch("/api/v1/admin/users/B003", headers=admin, json={"is_active": False}).status_code == 200
    assert client.get("/api/v1/auth/me", headers=user).status_code in (401, 403)


def test_refresh_rotation_and_reuse_detection(client):
    r = client.post("/api/v1/auth/login", json={"login": "B002", "password": PASSWORD})
    rt1 = r.json()["refresh_token"]
    r2 = client.post("/api/v1/auth/refresh", json={"refresh_token": rt1})
    assert r2.status_code == 200
    rt2 = r2.json()["refresh_token"]
    # replaying the old token revokes the whole family
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": rt1}).status_code == 401
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": rt2}).status_code == 401


def test_cookie_refresh_requires_csrf_header(client):
    client.post("/api/v1/auth/login", json={"login": "B002", "password": PASSWORD, "mode": "cookie"})
    assert client.post("/api/v1/auth/refresh").status_code == 403
    assert client.post("/api/v1/auth/refresh", headers={"X-Requested-With": "gsaral-ui"}).status_code == 200


def test_api_key_lifecycle(client):
    h = login(client, "G002")
    key = client.post("/api/v1/auth/api-keys", headers=h, json={"name": "ci"}).json()["api_key"]
    assert client.get("/api/v1/auth/me", headers={"X-API-Key": key}).json()["user_code"] == "G002"
    # API keys cannot mint more keys
    assert client.post("/api/v1/auth/api-keys", headers={"X-API-Key": key}, json={"name": "x"}).status_code == 403
    kid = client.get("/api/v1/auth/api-keys", headers=h).json()[0]["id"]
    client.delete(f"/api/v1/auth/api-keys/{kid}", headers=h)
    assert client.get("/api/v1/auth/me", headers={"X-API-Key": key}).status_code == 401


def test_rate_limit_per_subscription(client):
    from src.security.ratelimit import RateLimiter, set_rate_limiter

    set_rate_limiter(RateLimiter())
    h = login(client, "B003")  # BRONZE: 20/min
    codes = [client.get("/api/v1/auth/me", headers=h).status_code for _ in range(25)]
    assert 429 in codes


def test_oversized_body_rejected(client, settings):
    h = login(client, "B002")
    big = "x" * (settings.security.max_request_bytes + 10)
    r = client.post("/api/v1/ask", headers={**h, "Content-Type": "application/json"}, content=big)
    assert r.status_code == 413


def test_errors_do_not_leak_internals(client, app):
    h = login(client, "G002")

    async def boom(*a, **k):
        raise RuntimeError("db password=hunter2 at 10.0.0.5")

    app.state.fake_llm.generate_rag_answer = boom
    client.app.state.opensearch_client.bulk_index_chunks(
        [{"chunk_data": {"doc_id": "d", "arxiv_id": "d", "chunk_text": "pension rules", "subscription_tier": "GOLD", "acl": ["public"], "classification_level": 0}, "embedding": [0.0] * 16}]
    )
    r = client.post("/api/v1/ask", headers=h, json={"query": "pension rules"})
    assert r.status_code == 500 and "hunter2" not in r.text


def test_new_password_works_after_change(client):
    login(client, "S002")
    r = client.post("/api/v1/auth/login", json={"login": "S002", "password": NEW_PASSWORD})
    assert r.status_code == 200 and r.json()["user"]["must_change_password"] is False
