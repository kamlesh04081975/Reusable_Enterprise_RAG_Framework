"""FinOps: per-request metering, budgets, tier model policy, scoped reporting, recommendations."""

from sqlalchemy import select
from src.finops.meter import RequestMeter, load_pricing
from src.iam.models import Subscription, UsageRecord

from tests.gsaral.conftest import login, upload


def seed_doc(client, tier="BRONZE"):
    admin = login(client, "M001")
    upload(client, admin, tier, "doc.txt", "Interest rate for fixed deposit is 7 percent for senior citizens.")
    return admin


def test_meter_pricing():
    pricing = load_pricing("config/finops/pricing.yaml")
    m = RequestMeter(endpoint="ask")
    m.add_llm("gpt-4o-mini", 1_000_000, 1_000_000)
    assert abs(m.cost_usd(pricing) - (0.15 + 0.60 + pricing["per_request_overhead_usd"])) < 1e-6
    m2 = RequestMeter()
    m2.add_llm("gpt-4o-mini-2024-07-18", 1_000_000, 0)  # dated suffix resolves to base price
    assert abs(m2.cost_usd(pricing) - (0.15 + pricing["per_request_overhead_usd"])) < 1e-6
    m3 = RequestMeter()
    m3.add_llm("mystery-model", 1, 1)
    m3.cost_usd(pricing)
    assert "mystery-model" in m3.unknown_models


def test_every_request_is_recorded(client, store):
    seed_doc(client)
    h = login(client, "B002")
    r = client.post("/api/v1/ask", headers=h, json={"query": "fixed deposit interest rate"})
    assert r.status_code == 200, r.text
    with store.session() as s:
        rows = s.scalars(select(UsageRecord).where(UsageRecord.user_code == "B002")).all()
    assert len(rows) == 1
    row = rows[0]
    assert row.subscription_code == "BRONZE" and row.endpoint == "ask" and row.prompt_tokens == 1000 and row.cost_usd > 0
    assert row.embedding_tokens > 0 and row.query_fingerprint  # raw query is never stored


def test_ingestion_cost_is_recorded(client, store):
    seed_doc(client, "GOLD")
    with store.session() as s:
        rows = s.scalars(select(UsageRecord).where(UsageRecord.endpoint == "ingest")).all()
    assert rows and rows[0].subscription_code == "GOLD" and rows[0].embedding_tokens > 0


def test_tier_model_policy(client):
    h = login(client, "S002")  # SILVER allows only gpt-4o-mini and cannot choose
    assert client.post("/api/v1/ask", headers=h, json={"query": "rates", "model": "gpt-4o"}).status_code == 403
    g = login(client, "G001")  # GOLD admin may choose among allowed
    seed_doc(client, "GOLD")
    r = client.post("/api/v1/ask", headers=g, json={"query": "fixed deposit", "model": "gpt-4o"})
    assert r.status_code == 200
    assert client.app.state.fake_llm.calls[-1]["model"] == "gpt-4o"


def test_default_model_comes_from_subscription(client):
    seed_doc(client, "GOLD")
    client.post("/api/v1/ask", headers=login(client, "G002"), json={"query": "fixed deposit"})
    assert client.app.state.fake_llm.calls[-1]["model"] == "gpt-4o"  # GOLD default
    seed_doc(client, "BRONZE")
    client.post("/api/v1/ask", headers=login(client, "B002"), json={"query": "fixed deposit"})
    assert client.app.state.fake_llm.calls[-1]["model"] == "gpt-4o-mini"


def test_top_k_clamped_to_subscription(client):
    seed_doc(client)
    h = login(client, "B002")  # BRONZE max_top_k 5
    client.post("/api/v1/ask", headers=h, json={"query": "fixed deposit", "top_k": 10})
    body = client.app.state.opensearch_client.client.last_bodies[-1]
    assert body["size"] <= 5


def test_budget_exhaustion_blocks_with_402(client, store):
    from sqlalchemy import func

    seed_doc(client)  # ingestion embedding cost is charged to the BRONZE budget too
    with store.session() as s:
        spent = s.execute(select(func.sum(UsageRecord.cost_usd)).where(UsageRecord.subscription_code == "BRONZE")).scalar() or 0
        s.scalars(select(Subscription).where(Subscription.code == "BRONZE")).first().monthly_budget_usd = spent + 0.000001
    h = login(client, "B002")
    assert client.post("/api/v1/ask", headers=h, json={"query": "fixed deposit"}).status_code == 200  # first spend
    r = client.post("/api/v1/ask", headers=h, json={"query": "fixed deposit again"})
    assert r.status_code == 402
    assert client.get("/api/v1/finops/me", headers=h).json()["exhausted"]


def test_per_user_budget_override(client, store):
    seed_doc(client)
    admin = login(client, "M001")
    assert client.patch("/api/v1/admin/users/B003", headers=admin, json={"monthly_budget_usd": 0.0000001}).status_code == 200
    h = login(client, "B003")
    client.post("/api/v1/ask", headers=h, json={"query": "fixed deposit"})
    assert client.post("/api/v1/ask", headers=h, json={"query": "fixed deposit 2"}).status_code == 402
    # other bronze users unaffected
    assert client.post("/api/v1/ask", headers=login(client, "B002"), json={"query": "fixed deposit"}).status_code == 200


def test_tier_admin_cannot_set_budgets(client):
    r = client.patch("/api/v1/admin/users/G002", headers=login(client, "G001"), json={"monthly_budget_usd": 999})
    assert r.status_code == 403


def test_finops_reporting_is_scoped(client):
    seed_doc(client)
    seed_doc(client, "GOLD")
    client.post("/api/v1/ask", headers=login(client, "B002"), json={"query": "fixed deposit"})
    client.post("/api/v1/ask", headers=login(client, "G002"), json={"query": "fixed deposit"})
    g = client.get("/api/v1/finops/usage", headers=login(client, "G001")).json()
    assert {r["key"] for r in g["by_subscription"]} == {"GOLD"}
    m = client.get("/api/v1/finops/usage", headers=login(client, "M001")).json()
    assert {"GOLD", "BRONZE"} <= {r["key"] for r in m["by_subscription"]}
    assert client.get("/api/v1/finops/usage?subscription=SILVER", headers=login(client, "G001")).status_code == 403
    assert client.get("/api/v1/finops/usage", headers=login(client, "B002")).status_code == 403


def test_recommendations_flag_repeated_questions(client):
    seed_doc(client)
    h = login(client, "B002")
    for _ in range(4):
        client.post("/api/v1/ask", headers=h, json={"query": "fixed deposit interest rate"})
    recs = client.get("/api/v1/finops/recommendations", headers=login(client, "M001")).json()["recommendations"]
    assert any("Repeated questions" in r["title"] for r in recs)
