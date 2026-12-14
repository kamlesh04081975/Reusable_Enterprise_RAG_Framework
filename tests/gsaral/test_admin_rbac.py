"""Admin layer: MainAdmin vs tier admins, privilege-escalation guards, subscription-wise uploads."""

from tests.gsaral.conftest import login, upload


def test_upload_requires_subscription_choice(client):
    h = login(client, "G001")
    r = client.post("/api/v1/ingest/upload", headers=h, data={"subscription": ""}, files={"files": ("a.txt", b"hello", "text/plain")})
    assert r.status_code == 422


def test_upload_targets_question(client):
    q = client.get("/api/v1/ingest/subscriptions", headers=login(client, "M001")).json()
    assert q["question"] == "Is this data for Golden, Silver or Bronze?"
    g = client.get("/api/v1/ingest/subscriptions", headers=login(client, "G001")).json()
    assert [s["code"] for s in g["subscriptions"]] == ["GOLD"]


def test_golden_admin_cannot_upload_to_silver(client):
    h = login(client, "G001")
    assert upload(client, h, "SILVER", "x.txt", "silver data").status_code == 403
    assert upload(client, h, "GOLD", "x.txt", "gold data").status_code == 202


def test_end_user_cannot_upload(client):
    assert upload(client, login(client, "G002"), "GOLD", "x.txt", "data").status_code == 403


def test_classification_ceiling_per_subscription(client):
    # BRONZE holds data up to 'internal'
    r = upload(client, login(client, "M001"), "BRONZE", "x.txt", "data", classification="confidential")
    assert r.status_code == 422


def test_abac_restricted_upload_needs_clearance(client):
    # S001 has confidential clearance; SILVER ceiling is confidential anyway → test on GOLD with a GOLD admin w/o clearance
    admin = login(client, "M001")
    client.patch("/api/v1/admin/users/G001", headers=admin, json={"attributes": {"department": "Ops", "clearance": "internal"}})
    r = upload(client, login(client, "G001"), "GOLD", "x.txt", "secret", classification="restricted")
    assert r.status_code == 403 and "policy" in r.json()["detail"]


def test_only_main_admin_creates_subscriptions(client):
    body = {"code": "PLATINUM", "name": "Platinum", "rank": 40, "monthly_budget_usd": 1000, "max_classification": 3}
    assert client.post("/api/v1/admin/subscriptions", headers=login(client, "G001"), json=body).status_code == 403
    admin = login(client, "M001")
    r = client.post("/api/v1/admin/subscriptions", headers=admin, json=body)
    assert r.status_code == 201, r.text
    assert set(r.json()["groups"]) == {"PlatinumAdmin", "PlatinumUser"}
    groups = {g["name"]: g for g in client.get("/api/v1/admin/groups", headers=admin).json()}
    assert groups["PlatinumAdmin"]["parent"] == "MainAdmin"
    # the new tier immediately accepts data
    assert client.get("/api/v1/ingest/subscriptions", headers=admin).json()["subscriptions"][0]["code"] == "PLATINUM"


def test_admin_groups_are_children_of_main_admin(client):
    groups = {g["name"]: g for g in client.get("/api/v1/admin/groups", headers=login(client, "M001")).json()}
    for name in ("GoldenAdmin", "SilverAdmin", "BronzeAdmin"):
        assert groups[name]["parent"] == "MainAdmin" and groups[name]["is_admin_group"]


def test_tier_admin_cannot_manage_admin_groups(client):
    h = login(client, "G001")
    r = client.patch("/api/v1/admin/groups/GoldenAdmin", headers=h, json={"add_members": ["G002"]})
    assert r.status_code == 403


def test_tier_admin_cannot_touch_other_tier_users(client):
    h = login(client, "G001")
    assert client.patch("/api/v1/admin/users/S002", headers=h, json={"display_name": "x"}).status_code == 403
    assert client.post("/api/v1/admin/users", headers=h, json={"user_code": "S099", "groups": ["SilverUser"]}).status_code == 403
    codes = {u["user_code"] for u in client.get("/api/v1/admin/users", headers=h).json()}
    assert codes and all(c.startswith("G") for c in codes)


def test_tier_admin_creates_user_in_own_tier(client):
    h = login(client, "G001")
    r = client.post("/api/v1/admin/users", headers=h, json={"user_code": "G004", "display_name": "New", "groups": ["GoldenUser"],
                                                             "attributes": {"department": "Wealth", "clearance": "internal"}})
    assert r.status_code == 201, r.text
    assert r.json()["temporary_password"]
    assert client.post("/api/v1/auth/login", json={"login": "G004", "password": r.json()["temporary_password"]}).status_code == 200


def test_cannot_grant_clearance_above_own(client):
    h = login(client, "S001")  # confidential
    r = client.post("/api/v1/admin/users", headers=h, json={"user_code": "S010", "groups": ["SilverUser"], "attributes": {"clearance": "restricted"}})
    assert r.status_code == 403


def test_tier_admin_cannot_attach_platform_role(client):
    h = login(client, "G001")
    r = client.post("/api/v1/admin/groups", headers=h, json={"name": "GoldOps", "subscription": "GOLD", "roles": ["MainAdminRole"]})
    assert r.status_code in (403, 422)
    ok = client.post("/api/v1/admin/groups", headers=h, json={"name": "GoldOps", "subscription": "GOLD", "roles": ["goldenRole"]})
    assert ok.status_code == 201, ok.text


def test_user_cannot_escalate_self(client):
    h = login(client, "G002")
    assert client.patch("/api/v1/admin/users/G002", headers=h, json={"add_groups": ["GoldenAdmin"]}).status_code == 403
    assert client.patch("/api/v1/admin/users/G002", headers=h, json={"attributes": {"clearance": "restricted"}}).status_code == 403


def test_tier_admin_cannot_edit_main_admin(client):
    assert client.patch("/api/v1/admin/users/M001", headers=login(client, "G001"), json={"display_name": "pwned"}).status_code == 403


def test_convert_dummy_to_sso_requires_email(client):
    admin = login(client, "M001")
    assert client.patch("/api/v1/admin/users/G003", headers=admin, json={"auth_provider": "oidc"}).status_code == 422
    r = client.patch("/api/v1/admin/users/G003", headers=admin, json={"email": "riya@gsaralfinance.example", "auth_provider": "oidc"})
    assert r.status_code == 200 and r.json()["auth_provider"] == "oidc" and r.json()["is_dummy"] is False


def test_audit_scoping(client):
    upload(client, login(client, "G001"), "SILVER", "x.txt", "nope")  # denied, audited under SILVER
    g_audit = client.get("/api/v1/admin/audit", headers=login(client, "G001")).json()
    assert all(a["subscription"] in (None, "GOLD") or a["subscription"] == "GOLD" for a in g_audit)
    all_audit = client.get("/api/v1/admin/audit?decision=deny", headers=login(client, "M001")).json()
    assert any(a["action"] == "ingest:upload" and a["subscription"] == "SILVER" for a in all_audit)
    assert client.get("/api/v1/admin/audit", headers=login(client, "B002")).status_code == 403


def test_tier_admin_cannot_promote_user_group_to_admin(client):
    h = login(client, "G001")
    r = client.patch("/api/v1/admin/groups/GoldenUser", headers=h, json={"roles": ["goldenRole", "goldenAdminRole"]})
    assert r.status_code == 403
    r = client.post("/api/v1/admin/groups", headers=h, json={"name": "ShadowAdmins", "subscription": "GOLD", "roles": ["goldenAdminRole"]})
    assert r.status_code == 403


def test_tier_admin_cannot_map_idp_groups(client):
    h = login(client, "G001")
    r = client.post("/api/v1/admin/groups", headers=h,
                    json={"name": "GoldAll", "subscription": "GOLD", "roles": ["goldenRole"], "external_group_name": "SilverUser"})
    assert r.status_code == 403
    assert client.patch("/api/v1/admin/groups/GoldenUser", headers=h, json={"external_group_name": "SilverUser"}).status_code == 403
    # MainAdmin may
    assert client.patch("/api/v1/admin/groups/GoldenUser", headers=login(client, "M001"), json={"external_group_name": "GoldenUser"}).status_code == 200


def test_end_user_cannot_enumerate_user_codes(client):
    assert client.get("/api/v1/admin/users/next-code?prefix=G", headers=login(client, "G002")).status_code == 403
    assert client.get("/api/v1/admin/users/next-code?prefix=G", headers=login(client, "G001")).json()["user_code"] == "G004"
