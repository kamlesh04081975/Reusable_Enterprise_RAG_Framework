import os
from pathlib import Path
from typing import List, Literal, Optional

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).parent.parent
ENV_FILE_PATH = PROJECT_ROOT / ".env"


class BaseConfigSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        extra="ignore",
        frozen=True,
        env_nested_delimiter="__",
        case_sensitive=False,
    )


class ArxivSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="ARXIV__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    base_url: str = "https://export.arxiv.org/api/query"
    pdf_cache_dir: str = "./data/arxiv_pdfs"
    rate_limit_delay: float = 3.0
    timeout_seconds: int = 60
    max_results: int = 15
    search_category: str = "cs.AI"
    download_max_retries: int = 3
    download_retry_delay_base: float = 5.0
    max_concurrent_downloads: int = 5
    max_concurrent_parsing: int = 1

    namespaces: dict = {
        "atom": "http://www.w3.org/2005/Atom",
        "opensearch": "http://a9.com/-/spec/opensearch/1.1/",
        "arxiv": "http://arxiv.org/schemas/atom",
    }

    @field_validator("pdf_cache_dir")
    @classmethod
    def validate_cache_dir(cls, v: str) -> str:
        os.makedirs(v, exist_ok=True)
        return v


class PDFParserSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="PDF_PARSER__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    max_pages: int = 30
    max_file_size_mb: int = 20
    do_ocr: bool = False
    do_table_structure: bool = True


class ChunkingSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="CHUNKING__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    chunk_size: int = 600  # Target words per chunk
    overlap_size: int = 100  # Words to overlap between chunks
    min_chunk_size: int = 100  # Minimum words for a valid chunk
    section_based: bool = True  # Use section-based chunking when available


class OpenSearchSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="OPENSEARCH__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    host: str = "http://localhost:9200"
    index_name: str = "arxiv-papers"
    chunk_index_suffix: str = "chunks"  # Creates single hybrid index: {index_name}-{suffix}
    max_text_size: int = 1000000

    # Vector search settings
    vector_dimension: int = 1024  # Jina embeddings dimension
    vector_space_type: str = "cosinesimil"  # cosinesimil, l2, innerproduct

    # Hybrid search settings
    rrf_pipeline_name: str = "hybrid-rrf-pipeline"
    hybrid_search_size_multiplier: int = 2  # Get k*multiplier for better recall


class LangfuseSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="LANGFUSE__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    public_key: str = ""
    secret_key: str = ""
    host: str = "https://us.cloud.langfuse.com"
    enabled: bool = True
    flush_at: int = 15  # Number of events before flushing
    flush_interval: float = 1.0  # Seconds between flushes
    max_retries: int = 3
    timeout: int = 30
    debug: bool = False


class RedisSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="REDIS__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    url: str = "redis://localhost:6379"
    ttl_hours: int = 6


class TelegramSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="TELEGRAM__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    bot_token: str = ""
    enabled: bool = False
    # Zero trust: Telegram chats act as a mapped platform user. "<telegram_id>:<USER_CODE>,..."
    user_map: str = ""
    # Fallback identity for unmapped chats (empty = refuse unmapped chats)
    service_user_code: str = ""


class MCPSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="MCP__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    enabled: bool = True
    path: str = "/mcp"


class BedrockSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="BEDROCK__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    aws_access_key_id: str = ""
    aws_secret_access_key: SecretStr = SecretStr("")
    aws_region: str = "us-east-1"
    model_id: str = "meta.llama3-1-70b-instruct-v1:0"
    guardrail_id: str = ""
    guardrail_version: str = "DRAFT"


class LogfireSettings(BaseConfigSettings):
    model_config = SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix="LOGFIRE__",
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )

    enabled: bool = True
    token: str = ""
    service_name: str = "arxiv-rag"
    environment: str = "development"
    # "if-token-present" | "true" | "false"
    send_to_logfire: str = "if-token-present"


def _sub_settings(prefix: str) -> SettingsConfigDict:
    return SettingsConfigDict(
        env_file=[".env", str(ENV_FILE_PATH)],
        env_prefix=prefix,
        extra="ignore",
        frozen=True,
        case_sensitive=False,
    )


class IAMSettings(BaseConfigSettings):
    """Identity & access management (GSaralCloud layer)."""

    model_config = _sub_settings("IAM__")

    # Separate DB URL is optional; defaults to POSTGRES_DATABASE_URL. sqlite:// is allowed for local/tests.
    database_url: str = ""
    # HS256 signing key for first-party tokens. MUST be overridden outside development.
    jwt_secret: SecretStr = SecretStr("dev-only-change-me-dev-only-change-me-32b")
    jwt_issuer: str = "gsaralcloud-rag"
    jwt_audience: str = "gsaralcloud-rag-api"
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    # Zero trust: no anonymous access to data-plane endpoints.
    allow_anonymous: bool = False
    # Local username/password login (for dummy seeded users). Disable once SSO is live.
    allow_local_login: bool = True
    seed_on_startup: bool = True
    seed_file: str = "config/iam/seed.yaml"
    seed_default_password: SecretStr = SecretStr("")  # empty -> random per user, printed once to logs
    abac_policy_file: str = "config/iam/abac_policies.yaml"
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    # Protect /docs, /redoc, /openapi.json behind auth outside development
    expose_docs: bool = True


class OIDCSettings(BaseConfigSettings):
    """OpenID Connect SSO (Keycloak, Microsoft Entra ID, Okta, Auth0, AWS Cognito, Google)."""

    model_config = _sub_settings("OIDC__")

    enabled: bool = False
    provider_name: str = "keycloak"
    # Browser-facing issuer, e.g. http://localhost:8081/realms/gsaral
    issuer: str = ""
    # Optional in-cluster discovery URL when the API reaches the IdP on a different host name
    internal_discovery_url: str = ""
    client_id: str = ""
    client_secret: SecretStr = SecretStr("")
    redirect_uri: str = "http://localhost:8000/api/v1/auth/sso/callback"
    scopes: str = "openid email profile"
    groups_claim: str = "groups"
    # Accept IdP access tokens directly as Bearer tokens (API clients / SPAs)
    accept_idp_access_tokens: bool = True
    # Create a local user on first SSO login (Just-In-Time provisioning)
    jit_provisioning: bool = True
    # Only these email domains may sign in via SSO (comma separated, empty = any)
    allowed_email_domains: str = ""


class SecuritySettings(BaseConfigSettings):
    model_config = _sub_settings("SECURITY__")

    cors_allowed_origins: str = "http://localhost:8000"
    max_request_bytes: int = 30 * 1024 * 1024
    rate_limit_enabled: bool = True
    prompt_guard_enabled: bool = True
    # block | flag  (flag = allow but audit + header)
    prompt_guard_mode: Literal["block", "flag"] = "block"
    pii_redaction_in_logs: bool = True
    hsts_enabled: bool = False  # enable behind TLS
    # Honour X-Forwarded-For only when the API sits behind a trusted ingress (k8s ingress / ALB)
    trust_forwarded_for: bool = False


class FinOpsSettings(BaseConfigSettings):
    model_config = _sub_settings("FINOPS__")

    enabled: bool = True
    pricing_file: str = "config/finops/pricing.yaml"
    usd_to_inr: float = 85.0
    budget_warning_ratio: float = 0.8
    # hard = block when budget exhausted; soft = allow and warn
    enforcement: Literal["hard", "soft"] = "hard"


class DomainSettings(BaseConfigSettings):
    """Per-client knowledge domain. Drives the agent's guardrail, routing and answer prompts so a
    copy of the framework can serve e.g. a bank instead of arXiv papers without code changes."""

    model_config = _sub_settings("DOMAIN__")

    description: str = "academic research papers from arXiv in Computer Science, AI and Machine Learning"
    topics: str = "CS/AI/ML research topics (neural networks, algorithms, models, architectures, techniques)"
    document_noun: str = "research papers"
    in_scope_examples: str = '"What are transformer architectures?", "How does BERT work?"'
    out_of_scope_examples: str = '"What is a dog?", "Hello", "What is 2+2?"'
    citation_hint: str = "paper titles or arXiv IDs"


class IngestionSettings(BaseConfigSettings):
    model_config = _sub_settings("INGESTION__")

    # Pre-defined drop location. Files go to <drop_root>/<SUBSCRIPTION_CODE>/...
    drop_root: str = "./data/client_drop"
    allowed_extensions: str = ".pdf,.txt,.md,.csv,.json,.html,.htm,.docx"
    max_file_mb: int = 25
    # Optional S3 source: s3://<bucket>/<prefix>/<SUBSCRIPTION_CODE>/...
    s3_bucket: str = ""
    s3_prefix: str = "client-drop"
    embedding_model_name: str = "jina-embeddings-v3"
    # Default access metadata stamped on arXiv papers indexed by the legacy Airflow DAG
    default_arxiv_subscription: str = "BRONZE"


class Settings(BaseConfigSettings):
    app_version: str = "0.1.0"
    debug: bool = True
    environment: Literal["development", "staging", "production"] = "development"
    service_name: str = "rag-api"

    postgres_database_url: str = "postgresql://rag_user:rag_password@localhost:5432/rag_db"
    postgres_echo_sql: bool = False
    postgres_pool_size: int = 5
    postgres_max_overflow: int = 0

    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    openai_timeout: int = 60

    # LLM provider: "openai" or "bedrock"
    provider: str = "openai"

    # Jina AI embeddings configuration
    jina_api_key: str = ""

    arxiv: ArxivSettings = Field(default_factory=ArxivSettings)
    pdf_parser: PDFParserSettings = Field(default_factory=PDFParserSettings)
    chunking: ChunkingSettings = Field(default_factory=ChunkingSettings)
    opensearch: OpenSearchSettings = Field(default_factory=OpenSearchSettings)
    langfuse: LangfuseSettings = Field(default_factory=LangfuseSettings)
    redis: RedisSettings = Field(default_factory=RedisSettings)
    telegram: TelegramSettings = Field(default_factory=TelegramSettings)
    mcp: MCPSettings = Field(default_factory=MCPSettings)
    logfire: LogfireSettings = Field(default_factory=LogfireSettings)
    bedrock: BedrockSettings = Field(default_factory=BedrockSettings)
    iam: IAMSettings = Field(default_factory=IAMSettings)
    oidc: OIDCSettings = Field(default_factory=OIDCSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    finops: FinOpsSettings = Field(default_factory=FinOpsSettings)
    ingestion: IngestionSettings = Field(default_factory=IngestionSettings)
    domain: DomainSettings = Field(default_factory=DomainSettings)

    @property
    def iam_database_url(self) -> str:
        return self.iam.database_url or self.postgres_database_url

    @field_validator("postgres_database_url")
    @classmethod
    def validate_database_url(cls, v: str) -> str:
        if not (v.startswith("postgresql://") or v.startswith("postgresql+psycopg2://")):
            raise ValueError("Database URL must start with 'postgresql://' or 'postgresql+psycopg2://'")
        return v


def get_settings() -> Settings:
    return Settings()
