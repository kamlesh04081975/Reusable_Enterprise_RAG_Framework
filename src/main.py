import fcntl
import logging
import os
from contextlib import asynccontextmanager

import logfire
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from src.config import get_settings
from src.db.factory import make_database
from src.mcp_server.server import MCPContext, mcp, set_mcp_context
from src.finops.metered import MeteredEmbeddings, MeteredLLMClient
from src.iam.abac import ABACEngine, set_abac_engine
from src.iam.seed import seed_from_file
from src.iam.store import init_store
from src.routers import admin, agentic_ask, auth, finops, hybrid_search, ingest, ping
from src.routers.a2a import router as a2a_router
from src.routers.ask import ask_router, stream_router
from src.routers.supervisor_ask import router as supervisor_router
from src.services.agents.factory import make_agentic_rag_service
from src.services.arxiv.factory import make_arxiv_client
from src.services.bedrock_guardrails.factory import make_bedrock_guardrails_service
from src.services.bedrock_llm.factory import make_bedrock_llm_client
from src.services.cache.factory import make_cache_client
from src.services.embeddings.factory import make_embeddings_service
from src.services.langfuse.factory import make_langfuse_tracer
from src.services.logfire.factory import configure_logfire
from src.services.openai_llm.factory import make_openai_llm_client
from src.services.opensearch.factory import make_opensearch_client
from src.services.pdf_parser.factory import make_pdf_parser_service
from src.services.telegram.factory import make_telegram_service
from src.security.gateway import ZeroTrustGateway
from src.security.logging_filter import install_pii_log_filter
from src.security.ratelimit import RateLimiter, set_rate_limiter

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

UI_DIR = os.path.join(os.path.dirname(__file__), "admin_ui")


def _production_guards(settings) -> None:
    """Refuse to start with development secrets outside development (fail secure)."""
    if settings.environment == "development":
        return
    problems = []
    if settings.iam.jwt_secret.get_secret_value().startswith("dev-only") or len(settings.iam.jwt_secret.get_secret_value()) < 32:
        problems.append("IAM__JWT_SECRET must be a random value of at least 32 characters")
    if settings.iam.allow_anonymous:
        problems.append("IAM__ALLOW_ANONYMOUS must be false")
    if settings.iam.database_url.startswith("sqlite"):
        problems.append("IAM__DATABASE_URL must not be SQLite in staging/production")
    if problems:
        raise RuntimeError("Insecure configuration: " + "; ".join(problems))


def _init_iam(settings) -> None:
    def _seed() -> None:
        from src.iam.store import get_store

        with get_store().session() as s:
            seed_from_file(
                s,
                settings.iam.seed_file,
                settings.iam.seed_default_password.get_secret_value(),
                settings.environment,
            )

    # Table creation + seeding run under one cross-process lock (advisory lock on PostgreSQL), so
    # concurrent uvicorn workers / Kubernetes pods never race each other at startup.
    init_store(settings.iam_database_url, _seed if settings.iam.seed_on_startup else None)
    set_abac_engine(ABACEngine.from_file(settings.iam.abac_policy_file))
    logger.info("IAM ready (RBAC + ABAC + SSO=%s)", "on" if settings.oidc.enabled else "off")


# Create MCP HTTP app once at module level.
# path="/" places the route at "/" inside the sub-app so it matches when mounted at /mcp.
_mcp_http_app = mcp.http_app(path="/", stateless_http=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan for the API."""
    # MCP session manager must be started before any requests arrive.
    # All service init happens inside this context so the manager is alive
    # for the full duration the app is running.
    async with _mcp_http_app.lifespan(app):
        logger.info("Starting RAG API...")

        settings = get_settings()
        app.state.settings = settings
        if settings.security.pii_redaction_in_logs:
            install_pii_log_filter()
        _production_guards(settings)
        _init_iam(settings)

        # Configure Logfire first — wires stdlib logging bridge + auto-instrumentation.
        # Must run before any service factories so SQLAlchemy/Redis/httpx are instrumented
        # before their clients are created.
        configure_logfire(settings)
        if settings.logfire.enabled:
            logfire.instrument_fastapi(app, request_attributes_mapper=_skip_health)

        database = make_database()
        app.state.database = database
        logger.info("Database connected")

        # Initialize search service
        opensearch_client = make_opensearch_client()
        app.state.opensearch_client = opensearch_client

        if opensearch_client.health_check():
            logger.info("OpenSearch connected successfully")

            setup_results = opensearch_client.setup_indices(force=False)
            if setup_results.get("hybrid_index"):
                logger.info("Hybrid index created")
            else:
                logger.info("Hybrid index already exists")

            try:
                stats = opensearch_client.client.count(index=opensearch_client.index_name)
                logger.info(f"OpenSearch ready: {stats['count']} documents indexed")
            except Exception:
                logger.info("OpenSearch index ready (stats unavailable)")
        else:
            logger.warning("OpenSearch connection failed - search features will be limited")

        # Initialize other services
        app.state.arxiv_client = make_arxiv_client()
        app.state.pdf_parser = make_pdf_parser_service()
        # FinOps: every LLM / embedding call is metered transparently via these proxies.
        app.state.embeddings_service = MeteredEmbeddings(make_embeddings_service(), settings.ingestion.embedding_model_name)
        if settings.provider == "bedrock":
            app.state.llm_client = MeteredLLMClient(make_bedrock_llm_client(settings), settings.bedrock.model_id)
            logger.info(f"LLM provider: AWS Bedrock (model={settings.bedrock.model_id})")
        else:
            app.state.llm_client = MeteredLLMClient(make_openai_llm_client(), settings.openai_model)
            logger.info(f"LLM provider: OpenAI (model={settings.openai_model})")

        app.state.guardrails_service = make_bedrock_guardrails_service(settings)
        guardrail_status = f"guardrail_id={settings.bedrock.guardrail_id}" if settings.bedrock.guardrail_id else "disabled (no guardrail_id)"
        logger.info(f"Bedrock Guardrails: {guardrail_status}")

        app.state.langfuse_tracer = make_langfuse_tracer()
        app.state.cache_client = make_cache_client(settings)
        # Shared (multi-worker / multi-pod) rate limiting when Redis is reachable
        set_rate_limiter(RateLimiter(getattr(app.state.cache_client, "redis", None)))

        # Subscription-aware ingestion pipeline
        from src.ingestion.service import IngestionService
        from src.services.indexing.text_chunker import TextChunker

        app.state.ingestion_service = IngestionService(
            settings,
            app.state.opensearch_client,
            app.state.embeddings_service,
            TextChunker(
                chunk_size=settings.chunking.chunk_size,
                overlap_size=settings.chunking.overlap_size,
                min_chunk_size=settings.chunking.min_chunk_size,
            ),
        )
        logger.info("Services initialized: arXiv API client, PDF parser, OpenSearch, Embeddings, LLM, Guardrails, Langfuse, Cache")

        # Create shared agentic RAG service (used by both MCP and Telegram)
        agentic_rag_service = make_agentic_rag_service(
            opensearch_client=app.state.opensearch_client,
            llm_client=app.state.llm_client,
            embeddings_client=app.state.embeddings_service,
            langfuse_tracer=app.state.langfuse_tracer,
            guardrails_service=app.state.guardrails_service,
        )
        app.state.agentic_rag_service = agentic_rag_service

        # Supervisor agent — reuses existing agentic_rag_service and context
        from src.services.agents.context import Context
        from src.services.agents.supervisor_agent import SupervisorAgent

        supervisor_context = Context(
            llm_client=app.state.llm_client,
            opensearch_client=app.state.opensearch_client,
            embeddings_client=app.state.embeddings_service,
            langfuse_tracer=app.state.langfuse_tracer,
            guardrails_service=app.state.guardrails_service,
            model_name=(
                settings.bedrock.model_id if settings.provider == "bedrock" else settings.openai_model
            ),
        )
        app.state.supervisor_agent = SupervisorAgent(
            context=supervisor_context,
            agentic_rag_service=agentic_rag_service,
        )
        logger.info("SupervisorAgent initialized")

        # Wire MCP context so tools can reach all services
        if settings.mcp.enabled:
            set_mcp_context(
                MCPContext(
                    opensearch_client=app.state.opensearch_client,
                    embeddings_client=app.state.embeddings_service,
                    llm_client=app.state.llm_client,
                    langfuse_tracer=app.state.langfuse_tracer,
                    agentic_rag_service=agentic_rag_service,
                    database=app.state.database,
                )
            )
            logger.info(f"MCP server context (mounted at {settings.mcp.path})")

        # Initialize Telegram bot (Phase 7)
        # Only one worker process may run the polling bot; others skip.
        # fcntl.flock gives an exclusive non-blocking lock; kernel releases it when the
        # process exits, so a container restart cleanly re-acquires it.
        _telegram_lock_fd = None
        _telegram_lock_acquired = False
        try:
            _telegram_lock_fd = open("/tmp/telegram_bot.lock", "w")
            fcntl.flock(_telegram_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _telegram_lock_acquired = True
        except IOError:
            logger.info("Telegram bot lock held by another worker — skipping in this worker")

        if _telegram_lock_acquired:
            telegram_service = make_telegram_service(
                opensearch_client=app.state.opensearch_client,
                embeddings_client=app.state.embeddings_service,
                llm_client=app.state.llm_client,
                cache_client=app.state.cache_client,
                langfuse_tracer=app.state.langfuse_tracer,
                agentic_rag_service=agentic_rag_service,
            )

            if telegram_service:
                app.state.telegram_service = telegram_service
                try:
                    await telegram_service.start()
                    logger.info("Telegram bot started successfully")
                except Exception as e:
                    logger.error(f"Failed to start Telegram bot: {e}")
            else:
                logger.info("Telegram bot not configured - skipping initialization")

        logger.info("API ready")
        yield

        # Cleanup
        if hasattr(app.state, "telegram_service") and app.state.telegram_service:
            await app.state.telegram_service.stop()
            logger.info("Telegram bot stopped")

        if _telegram_lock_fd:
            fcntl.flock(_telegram_lock_fd, fcntl.LOCK_UN)
            _telegram_lock_fd.close()

        database.teardown()
        from src.iam.store import get_store

        get_store().dispose()
        logger.info("API shutdown complete")


_settings = get_settings()
_docs = _settings.iam.expose_docs

app = FastAPI(
    title="GSaralCloud RAG Framework API",
    description="Reusable, multi-subscription Agentic RAG framework (SSO · RBAC · ABAC · FinOps · zero trust)",
    version=os.getenv("APP_VERSION", "0.2.0"),
    lifespan=lifespan,
    docs_url="/docs" if _docs else None,
    redoc_url="/redoc" if _docs else None,
    openapi_url="/openapi.json" if _docs else None,
)

# Order matters: the gateway must wrap everything (incl. CORS pre-flight responses and /mcp).
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in _settings.security.cors_allowed_origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID", "X-Requested-With"],
    expose_headers=["X-Request-ID", "X-Request-Cost-USD", "X-Budget-Warning"],
)
app.add_middleware(ZeroTrustGateway, settings=_settings)

def _skip_health(request, attributes):
    return {} if request.url.path == "/api/v1/health" else attributes

# Include routers
app.include_router(ping.router, prefix="/api/v1")
app.include_router(hybrid_search.router, prefix="/api/v1")
app.include_router(ask_router, prefix="/api/v1")
app.include_router(stream_router, prefix="/api/v1")
app.include_router(agentic_ask.router)
app.include_router(a2a_router)
app.include_router(supervisor_router)
app.include_router(auth.router)
app.include_router(admin.router)
app.include_router(ingest.router)
app.include_router(finops.router)

# Admin UI (static SPA; all data comes from the authenticated APIs above)
if os.path.isdir(UI_DIR):
    app.mount("/admin", StaticFiles(directory=UI_DIR, html=True), name="admin-ui")


@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse("/admin/")

# Mount MCP sub-app (lifespan is composed inside the main lifespan above)
_mcp_settings = get_settings().mcp
if _mcp_settings.enabled:
    app.mount(_mcp_settings.path, _mcp_http_app)


if __name__ == "__main__":
    uvicorn.run(app, port=8000, host="0.0.0.0")
