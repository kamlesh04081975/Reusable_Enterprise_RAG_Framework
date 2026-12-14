"""Fixtures for GSaralCloud layer tests (SQLite IAM store, fake search/LLM, real routers + gateway)."""

from __future__ import annotations

import pytest
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from src.config import Settings  # noqa: E402
from src.finops.metered import MeteredEmbeddings, MeteredLLMClient  # noqa: E402
from src.iam.abac import ABACEngine, set_abac_engine  # noqa: E402
from src.iam.seed import seed_from_file  # noqa: E402
from src.iam.store import IAMStore, set_store  # noqa: E402
from src.security.ratelimit import RateLimiter, set_rate_limiter  # noqa: E402

from tests.gsaral.fakes import FakeEmbeddings, FakeLLM, FakeOpenSearchClient  # noqa: E402

PASSWORD = "Seed@Password123"
NEW_PASSWORD = "Str0ng!Passw0rd#2026"


@pytest.fixture()
def settings() -> Settings:
    return Settings()


@pytest.fixture()
def store(settings):
    s = IAMStore("sqlite://")
    s.create_all()
    set_store(s)
    set_abac_engine(ABACEngine.from_file(settings.iam.abac_policy_file))
    with s.session() as sess:
        seed_from_file(sess, settings.iam.seed_file, PASSWORD, "development")
    yield s
    set_store(None)
    s.dispose()


@pytest.fixture()
def app(settings, store):
    from src.ingestion.service import IngestionService
    from src.routers import admin, agentic_ask, auth, finops, hybrid_search, ingest
    from src.routers.ask import ask_router, stream_router
    from src.security.gateway import ZeroTrustGateway
    from src.services.indexing.text_chunker import TextChunker

    set_rate_limiter(RateLimiter())
    application = FastAPI()
    application.state.settings = settings
    application.state.opensearch_client = FakeOpenSearchClient(settings)
    application.state.embeddings_service = MeteredEmbeddings(FakeEmbeddings())
    application.state.fake_llm = FakeLLM()
    application.state.llm_client = MeteredLLMClient(application.state.fake_llm, "gpt-4o-mini")
    application.state.langfuse_tracer = None
    application.state.cache_client = None
    application.state.guardrails_service = None
    application.state.ingestion_service = IngestionService(
        settings, application.state.opensearch_client, application.state.embeddings_service,
        TextChunker(chunk_size=120, overlap_size=20, min_chunk_size=10),
    )
    for r in (auth.router, admin.router, ingest.router, finops.router, hybrid_search.router, agentic_ask.router):
        application.include_router(r if r.prefix.startswith("/api") else r, prefix="" if r.prefix.startswith("/api") else "/api/v1")
    application.include_router(ask_router, prefix="/api/v1")
    application.include_router(stream_router, prefix="/api/v1")

    @application.get("/api/v1/health")
    async def health():
        return {"status": "ok"}

    application.add_middleware(ZeroTrustGateway, settings=settings)
    return application


@pytest.fixture()
def client(app):
    with TestClient(app) as c:
        yield c


def login(client, code: str, password: str = PASSWORD, change: bool = True) -> dict:
    """Log in; complete the forced password change for seeded users. Returns auth headers."""
    r = client.post("/api/v1/auth/login", json={"login": code, "password": password})
    if r.status_code == 401 and password == PASSWORD:  # already rotated earlier in this test
        r = client.post("/api/v1/auth/login", json={"login": code, "password": NEW_PASSWORD})
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    if r.json()["user"]["must_change_password"] and change:
        r2 = client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={"current_password": password, "new_password": NEW_PASSWORD},
        )
        assert r2.status_code == 200, r2.text
        token = r2.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def upload(client, headers, subscription: str, filename: str, text: str, **form) -> dict:
    data = {"subscription": subscription, **form}
    r = client.post("/api/v1/ingest/upload", headers=headers, data=data, files={"files": (filename, text.encode(), "text/plain")})
    return r
