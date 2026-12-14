# Architecture and Design

## 1. Purpose

GSaralCloud RAG Framework is a configurable application platform for domain-specific knowledge assistants. It combines document ingestion, hybrid retrieval, LLM answer generation, agent orchestration, identity and authorization, usage metering, observability, and deployment resources.

This document describes the repository structure and the intended runtime flow. It is an implementation-oriented architecture, not a claim that every deployment has been independently security-certified.

## 2. Architectural principles

1. **Separate concerns.** Routers handle HTTP contracts. Services implement business workflows. Provider adapters isolate model and infrastructure dependencies.
2. **Server-side authorization.** The caller's identity and permissions determine document visibility. Client-supplied filters must never expand that visibility.
3. **Provider abstraction.** LLM and embedding integrations should be replaceable without rewriting the RAG workflow.
4. **Observable execution.** Requests should carry correlation IDs, trace context, usage records, and auditable authorization decisions.
5. **Domain configuration.** Domain prompts, vocabulary, subscriptions, budgets, and access policies should be configurable independently of core retrieval code.
6. **Safe failure.** Authentication and authorization should fail closed. Infrastructure failures should be observable and distinguishable from a valid empty retrieval result.

## 3. System context

```mermaid
flowchart TB
    subgraph Clients
      WEB[Admin UI / Browser]
      APP[Business Application]
      BOT[Telegram / MCP / A2A Client]
    end

    subgraph Platform
      API[FastAPI Application]
      GW[Zero Trust Gateway]
      IAM[Identity and Policy Services]
      RAG[Standard RAG and LangGraph]
      ING[Ingestion Services]
      ADM[Admin and FinOps APIs]
    end

    IDP[OIDC Provider]
    LLM[OpenAI / Bedrock / Ollama]
    EMB[Jina Embeddings]
    OS[(OpenSearch)]
    DB[(PostgreSQL)]
    CACHE[(Redis)]
    OBS[Langfuse / Logfire]

    WEB --> API
    APP --> API
    BOT --> API
    API --> GW
    IDP -. OIDC .-> IAM
    GW --> IAM
    GW --> RAG
    GW --> ING
    GW --> ADM
    RAG --> OS
    RAG --> LLM
    RAG --> EMB
    ING --> EMB
    ING --> OS
    IAM --> DB
    ADM --> DB
    API --> CACHE
    API --> OBS
```

## 4. Logical components

| Component | Repository location | Responsibility |
|---|---|---|
| HTTP application and lifecycle | `src/main.py` | FastAPI setup, dependency wiring, lifespan, service initialization |
| API routers | `src/routers/` | Ask, agentic ask, search, ingestion, auth, admin, FinOps, health |
| Configuration | `src/config.py`, `config/` | Typed settings, domain and provider configuration, IAM and FinOps policies |
| RAG workflow | `src/services/agents/` | LangGraph state, nodes, routing, grading, rewriting and answer generation |
| Search client | `src/services/opensearch/` | BM25, vector and hybrid search |
| Indexing | `src/services/indexing/` | Chunk creation, embedding and OpenSearch indexing |
| Ingestion | `src/ingestion/` | Validation, parsing, metadata and ingestion jobs |
| Provider adapters | `src/services/*llm/`, `embeddings/` | LLM and embedding integrations |
| Identity and access | `src/iam/` | Principal, local auth, OIDC, RBAC, ABAC, document access filters |
| Security controls | `src/security/` | Gateway, prompt screening, PII handling, rate limits |
| FinOps | `src/finops/` | Usage capture, budgets, pricing and recommendations |
| Cache | `src/services/cache/` | Redis integration |
| Observability | `src/services/langfuse/`, `logfire/` | Traces and instrumentation |
| Integration surface | `src/mcp_server/`, `src/services/a2a/`, `src/services/telegram/` | External agent and messaging integrations |
| Batch ingestion | `airflow/` | Example scheduled ingestion workflows |

## 5. Request lifecycle

### 5.1 Standard RAG

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant I as IAM / Policy
    participant R as Ask Router
    participant E as Embeddings
    participant S as OpenSearch
    participant M as LLM
    participant F as FinOps / Trace

    C->>G: POST /api/v1/ask
    G->>I: Authenticate and build principal
    I-->>G: Principal and claims
    G->>R: Forward authenticated request
    R->>I: Check permission, ABAC, model and budget policy
    R->>E: Embed question (hybrid mode)
    E-->>R: Query vector
    R->>S: BM25 + vector query with server access filter
    S-->>R: Ranked authorized chunks
    R->>M: Prompt with question and retrieved context
    M-->>R: Generated answer and usage
    R->>F: Meter usage, trace and audit
    R-->>C: Answer, sources and request metadata
```

The actual request path can differ by endpoint, provider, and configuration. Streaming requests use a streaming response path.

### 5.2 Agentic RAG

The LangGraph workflow is composed from nodes under `src/services/agents/nodes/`. The repository implements query/scope guard logic, retrieval, document grading, query rewriting, answer generation, and output guardrail handling.

```mermaid
flowchart TD
    START([Start]) --> GUARD[Input / domain guardrail]
    GUARD -->|Out of scope| DECLINE[Out-of-scope response]
    GUARD -->|Continue| RETRIEVE[Create retrieval tool call]
    RETRIEVE --> TOOL[Access-filtered retrieval tool]
    TOOL --> GRADE[Grade retrieved documents]
    GRADE -->|Relevant| ANSWER[Generate grounded answer]
    GRADE -->|Not relevant| REWRITE[Rewrite query]
    REWRITE --> RETRIEVE
    ANSWER --> OUTPUT[Output guardrail]
    OUTPUT --> END([End])
    DECLINE --> END
```

The retrieval tool calls the OpenSearch client. The client derives access filters from the current request principal. The graph should not accept a caller-supplied subscription or ACL filter as authority.

### 5.3 Ingestion

```mermaid
flowchart TD
    SRC[Upload / client drop folder / scheduled source]
    SRC --> VALIDATE[Validate file type, size and content]
    VALIDATE --> DEDUPE[SHA-256 duplicate check]
    DEDUPE --> PARSE[Parser selection and text extraction]
    PARSE --> META[Metadata, classification, ACL and subscription]
    META --> CHUNK[Chunking]
    CHUNK --> EMBED[Embedding generation]
    EMBED --> INDEX[OpenSearch bulk indexing]
    INDEX --> JOB[Persist ingestion job status]
```

Every business document should receive an explicit tenant/subscription, classification, and ACL policy. Defaults for demonstration or public research ingestion must not be reused blindly for private customer documents.

## 6. Retrieval and document security

The access filter in `src/iam/access_filter.py` is built from the authenticated principal and document policy. The documented conditions include:

- The document subscription must be visible to the principal.
- The document classification must not exceed the principal's effective clearance for that subscription.
- The document ACL must intersect the principal's ACL tokens.
- Optional department rules must be satisfied.

The OpenSearch client applies security filters to the BM25 query and to the vector k-NN query. This is important because filtering only after retrieval can leak content into downstream context and can reduce recall unpredictably.

### Trust boundary

```mermaid
flowchart LR
    USER[Untrusted request] --> API[API boundary]
    API --> AUTH[Trusted identity context]
    AUTH --> POLICY[Server-side policy decision]
    POLICY --> FILTER[Server-built OpenSearch filter]
    FILTER --> INDEX[(Search index)]
    INDEX --> CLEAN[Context sanitization]
    CLEAN --> MODEL[LLM]
```

Security rules:

- Never trust a subscription, role, ACL, classification, or user ID supplied in the request body as proof of authorization.
- Never expose raw OpenSearch access to untrusted clients.
- Do not use unrestricted system context for user-facing requests.
- Keep cache keys scoped to the effective authorization context.
- Treat retrieved document content as untrusted input. Prompt-injection screening is a defense-in-depth control, not a guarantee.

## 7. Data stores

| Store | Intended data | Operational concerns |
|---|---|---|
| OpenSearch | Document chunks, embeddings, metadata and search index | TLS, authentication, index backups, mappings, vector dimension consistency |
| PostgreSQL | IAM entities, audit and FinOps records, ingestion jobs | Backups, migrations, encryption, connection pooling |
| Redis | Cache and rate-limit state | TTL, eviction, authentication, network isolation, persistence needs |
| Langfuse / Logfire | Traces and operational telemetry | Data residency, prompt/response retention, PII redaction, access control |

Do not assume that telemetry is free of confidential data. Review the fields sent to external observability providers and configure retention and residency to match customer requirements.

## 8. Deployment topology

### Local Docker Compose

The default Compose stack includes the API, OpenSearch, and OpenSearch Dashboards. The `local` profile adds PostgreSQL, Redis, and Keycloak. The `arxiv` profile adds the optional Airflow workflow.

The local Compose configuration disables OpenSearch's security plugin and uses HTTP. This is suitable only for isolated local development and demonstration.

### Kubernetes / AWS

The repository includes Kustomize base resources and overlays. The documented EKS path is intended to use managed infrastructure such as RDS and ElastiCache where configured, and AWS identity/secrets mechanisms.

Before production deployment, verify:

- The chosen Kustomize overlay and image version.
- OpenSearch TLS, authentication and network access.
- Workload identity and least-privilege IAM roles.
- Secret injection from a secrets manager.
- Ingress TLS, WAF and private service exposure.
- Storage classes, backups, restore tests and capacity planning.
- Pod security, network policies, resource requests/limits, HPA and PDB.
- The CI/CD workflow applies the intended Kustomize overlay. The repository contains older deployment manifests and a legacy CD workflow that require review.

## 9. Configuration and extensibility

The main extension points are:

- LLM provider implementations behind the shared LLM client protocol.
- Embedding provider factory and client.
- Parser implementations and ingestion metadata.
- LangGraph nodes, conditional routing and tools.
- Domain prompts and `DOMAIN__*` configuration.
- RBAC permissions, ABAC policies and subscription seed data.
- FinOps model and embedding price configuration.
- MCP tools and A2A integration models.

For a new provider or workflow node, add tests for provider errors, timeouts, usage metering, trace propagation, access filtering, and fallback behavior.

## 10. Reliability, scaling and failure handling

Recommended operational behavior:

| Failure | Desired behavior |
|---|---|
| LLM provider unavailable | Bounded timeout, clear upstream error, no fabricated answer |
| Embedding provider unavailable | Explicitly configured BM25 fallback or clear error |
| OpenSearch unavailable | Health/readiness failure and observable service error, not a misleading successful empty result |
| PostgreSQL unavailable | Fail readiness for features that require IAM, audit or metering |
| Redis unavailable | Apply a documented safe fallback for cache/rate limits |
| Budget exhausted | Reject or warn according to policy and record the decision |
| Authorization context missing | Return no document access |
| Ingestion parser fails | Mark job failed with safe user-facing reason and actionable operator detail |

The API process should remain stateless where possible. Large ingestion jobs should be moved to a durable queue/worker model as load grows. Use bounded concurrency for embedding and indexing calls.

## 11. Evaluation strategy

Measure retrieval and answer quality independently.

### Retrieval metrics

- Recall@k
- Precision@k
- Mean Reciprocal Rank (MRR)
- Normalized Discounted Cumulative Gain (nDCG)
- Retrieval latency
- Empty-result and fallback rates

### Answer metrics

- Faithfulness / groundedness
- Answer relevance
- Citation correctness
- Context precision and context recall
- Abstention correctness for unsupported questions
- Latency and token cost

### Security metrics

- Cross-subscription leakage attempts
- ACL and classification enforcement
- Privilege escalation attempts
- Prompt-injection success rate
- Cache isolation
- Audit completeness

Use a versioned golden dataset with questions, expected source documents, expected facts, and negative/out-of-domain questions. Record model, prompt, chunking, embedding, index, and evaluation dataset versions for every run.

## 12. Known architecture limitations

The repository contains useful foundations, but the following should be treated as work items before a broad production rollout:

1. OpenSearch connection construction currently disables TLS certificate verification. Production configuration should make TLS and certificate validation configurable and secure by default.
2. The local Compose stack disables OpenSearch security. Production must use authenticated, encrypted OpenSearch or a managed secured service.
3. Search error handling in the OpenSearch client can return an empty result after an exception. Operational failures should be surfaced distinctly from a valid zero-hit search.
4. Some agent tool descriptions and legacy arXiv modules retain research-paper terminology. Generalize tool names, prompts, and metadata contracts for business-domain deployments.
5. The repository contains multiple deployment generations. Consolidate manifests and make CI/CD deploy one explicitly supported path.
6. Add a durable asynchronous ingestion worker and queue for large files and high-volume workloads.
7. Add automated RAG evaluation and regression thresholds to CI.
8. Validate tenant isolation and production configuration through independent security testing.

These are explicit improvement areas, not reasons to discard the current architecture.
