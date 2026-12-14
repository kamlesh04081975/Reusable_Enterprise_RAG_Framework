# GSaralCloud Reusable Enterprise Agentic RAG Platform

A configurable platform for building secure, domain-specific knowledge assistants and enterprise RAG applications from business data.

GSaralCloud Reusable Enterprise Agentic RAG Platform provides a shared foundation for document ingestion, hybrid retrieval, grounded response generation, agentic workflows, identity and access management, tenant-aware data access, usage governance, observability, and deployment. Teams can adapt the platform to a business function or industry by configuring its domain, data sources, access policies, models, and operational settings instead of building a new RAG stack for every use case.

The goal is to make RAG application development repeatable. The platform supplies reusable capabilities. A solution built on top of it supplies the domain-specific documents, terminology, workflows, policies, prompts, and user experience required by a particular organization.

> **Project maturity:** This repository is a feature-rich reference implementation and an extensible engineering foundation. It is not represented as a certified or production-hardened commercial product. Review the security, deployment, testing, and operational limitations in this document before using sensitive or regulated data.

Admin Module

<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/81941fe7-3c59-4938-8c19-d1dd69045738" />
<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/c411d365-557a-4f33-a577-2361900beb79" />
<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/f5cbcc10-c6fc-4cd9-9cf3-e9c52cd4263f" />
<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/60978fef-205e-470e-9bb7-a9eabb56c53a" />
<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/cca5d183-ba49-4e4a-bc60-df0caf3d3b63" />
<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/6db91658-5ea5-4b12-a9be-a6d8d9ace1ee" />
<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/8f2d82ed-90e3-4926-b945-bf5c950cc343" />
<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/55d204ba-ed3d-4f91-ba36-ac5f191d0709" />

User Module

<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/0abc20ae-4290-4698-80b7-10cfc35224b1" />










## Why this platform exists

Organizations often build separate RAG applications for policies, engineering documents, contracts, operations manuals, financial knowledge, customer support, and internal knowledge bases. Although the business content differs, many underlying capabilities remain the same:

- Ingest and process documents.
- Extract text, metadata, and access attributes.
- Split content into retrievable chunks and generate embeddings.
- Retrieve relevant information using lexical and semantic search.
- Generate answers grounded in retrieved evidence.
- Apply identity, tenant, role, and document-level access rules.
- Observe quality, latency, model usage, and cost.
- Operate and deploy the application reliably.

This project brings those reusable capabilities into one configurable platform. A new domain solution should primarily require domain configuration and integration work, not a complete rebuild of the ingestion, retrieval, security, and operations layers.

## Platform capabilities

| Capability area | What the repository provides |
|---|---|
| API and application layer | FastAPI endpoints and an administrative interface |
| RAG orchestration | LangGraph-based workflow components and standard RAG paths |
| Hybrid retrieval | OpenSearch BM25 and vector k-NN retrieval with Reciprocal Rank Fusion (RRF) |
| Embeddings | Jina integration and configurable embedding settings |
| LLM providers | Integrations for OpenAI, Amazon Bedrock, and Ollama |
| Document ingestion | File validation, parsing, chunking, metadata enrichment, embedding, and indexing components |
| Identity | Local authentication and OpenID Connect (OIDC) integration |
| Authorization | Role-based access control (RBAC), attribute-based access control (ABAC), subscription scopes, and document ACL concepts |
| Tenant and subscription controls | Subscription-aware access context and server-side retrieval filtering |
| Guardrails and policies | Input/security checks and model or budget policy integration points |
| FinOps | Token and embedding usage metering, budgets, model policies, and cost-related recommendations |
| Observability | Langfuse and Logfire integrations, request identifiers, traces, and audit events |
| Caching and throttling | Redis integration for caching and rate-limiting use cases |
| Agent and tool integration | MCP, A2A, and Telegram integration components |
| Batch ingestion | Apache Airflow example workflows |
| Deployment | Docker Compose, Docker, Kubernetes, and Kustomize assets |
| Quality assurance | Pytest suites and dedicated authorization test scenarios |

The table describes capabilities represented in the repository. The maturity and completeness of each integration depend on its configuration and execution path. A listed integration should not be interpreted as a claim that every possible production scenario has been validated.

## Design principles

1. **Reusable core, configurable domain.** Keep common ingestion, retrieval, orchestration, identity, and operational capabilities reusable across business domains.
2. **Security-aware retrieval.** Derive access filters from authenticated server-side context. Do not rely on a user-supplied query parameter to define or expand the user's data scope.
3. **Grounded responses.** Retrieve relevant source content and provide source context for answer generation. Validate answer quality and citation behavior for each target domain.
4. **Composable orchestration.** Use standard RAG for direct retrieval-and-answer flows and agentic orchestration where workflow decisions add value.
5. **Provider flexibility.** Support multiple model-provider integrations so deployments can select providers according to their technical, commercial, and governance requirements.
6. **Operational visibility.** Make model usage, token consumption, request traces, and relevant audit events observable.
7. **Incremental adoption.** Start with a focused domain use case and progressively configure additional capabilities as requirements mature.

## Architecture overview

```mermaid
flowchart TB
    USER[Users and Client Applications] --> API[FastAPI Application]
    IDP[OIDC Identity Provider] -. Authentication .-> API

    API --> IAM[Authentication and Access Context]
    IAM --> AUTHZ[RBAC, ABAC, Subscription and Document ACL Policies]
    AUTHZ --> ROUTES[API Routes: Ask, Agentic Ask, Search, Ingestion, Admin and FinOps]

    ROUTES --> GUARD[Input Checks, Guardrails and Model or Budget Policies]
    GUARD --> RAG[Standard RAG or LangGraph Agentic Workflow]
    RAG --> RETRIEVAL[Access-filtered Hybrid Retrieval]
    RETRIEVAL --> SEARCH[(OpenSearch: BM25 and Vector Index)]
    RAG --> PROVIDER[LLM Provider Integration]
    PROVIDER --> MODELS[OpenAI, Amazon Bedrock or Ollama]

    SOURCE[Documents and Configured Sources] --> INGEST[Validation, Parsing and Metadata]
    INGEST --> CHUNK[Chunking and Embedding]
    CHUNK --> SEARCH

    API --> DB[(PostgreSQL: Application, IAM, Audit and Usage Data)]
    API --> CACHE[(Redis: Cache and Rate Limiting)]
    API --> OBS[Langfuse and Logfire Integrations]
    API --> FINOPS[Usage Metering and Budget Controls]
    BATCH[Airflow Workflows] --> INGEST
    TOOLS[MCP, A2A and Other Integrations] <--> API
```

The diagram is a logical view. Exact service boundaries, data stores, and enabled integrations depend on the selected deployment profile and configuration.

For component responsibilities, request lifecycle, ingestion and retrieval sequences, trust boundaries, and deployment topology, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Standard RAG and Agentic RAG

The platform supports more than one retrieval-and-answer pattern.

### Standard RAG

A conventional request follows this high-level sequence:

1. Authenticate the caller and establish the access context.
2. Validate the request and apply relevant security and policy checks.
3. Retrieve relevant content using lexical and vector search.
4. Apply server-generated subscription, ACL, and classification filters.
5. Combine and rank retrieved results using the configured retrieval strategy, including RRF where applicable.
6. Prepare the context and invoke the configured LLM provider.
7. Return the response and available source information.
8. Record applicable usage, audit, and observability data.

### Agentic RAG

The agentic path uses LangGraph workflow components to coordinate retrieval and answer-generation steps. Depending on the configured workflow, these steps include scope validation, retrieval, document grading, query rewriting, answer generation, and output checks.

Agentic orchestration is useful when a question requires conditional workflow decisions or iterative retrieval. It should not be enabled by default for every query. Use the simplest workflow that meets the business requirement, then evaluate answer quality, latency, and cost.

## Reuse the platform for a new business domain

The platform is intended to support different domain-specific applications. Examples include:

| Domain solution | Example knowledge sources | Example user outcome |
|---|---|---|
| HR and employee knowledge assistant | HR policies, employee handbook, benefits documents | Answers grounded in approved HR material |
| Finance and compliance assistant | Finance policies, controls, audit documents | Policy and control lookup with access restrictions |
| Manufacturing knowledge assistant | SOPs, equipment manuals, maintenance records | Answers for plant and maintenance teams |
| IT operations assistant | Runbooks, incident records, architecture documents | Faster technical knowledge retrieval |
| Legal and contract assistant | Contracts, clauses, legal playbooks | Search and question answering over authorized documents |
| Customer support knowledge assistant | Product guides, FAQs, support knowledge articles | Consistent support answers from approved content |

These are example solution directions, not claims that each domain-specific application is already packaged or validated in this repository.

### Domain onboarding workflow

1. **Define the use case.** Identify users, business questions, supported topics, out-of-scope requests, and success measures.
2. **Prepare the knowledge sources.** Select representative documents and establish ownership, update frequency, retention, and deletion requirements.
3. **Configure the domain.** Set domain-specific terminology, instructions, and relevant `DOMAIN__*` settings.
4. **Configure ingestion.** Select supported file types, parsing behavior, chunking strategy, metadata fields, and source identifiers.
5. **Configure retrieval.** Set the index and embedding model. Keep embedding model and vector dimensions consistent between indexing and querying.
6. **Define access policies.** Configure subscriptions, groups, roles, document attributes, classifications, and ACL rules.
7. **Configure model and cost policies.** Select the provider and model settings, then review `config/finops/pricing.yaml` and applicable budgets.
8. **Build an evaluation set.** Create representative questions, expected source documents, expected answer criteria, and negative or unauthorized-access cases.
9. **Validate before release.** Test parsing, retrieval, answer grounding, citations, tenant isolation, access boundaries, latency, and cost.
10. **Deploy and operate.** Configure production identity, secrets, TLS, monitoring, backups, and operational ownership.

The seeded GOLD / SILVER / BRONZE tiers and finance sample documents are demonstration data. Replace them with the target organization's actual tenancy, authorization, and business policies. Tier inheritance is a configurable policy choice, not a universal default.

## Document ingestion lifecycle

```text
Document or configured source
          |
          v
File validation and duplicate checks
          |
          v
Parsing and text extraction
          |
          v
Metadata enrichment and access attributes
          |
          v
Chunking
          |
          v
Embedding generation
          |
          v
OpenSearch indexing
```

For an enterprise deployment, also define how document updates, deletion requests, parser changes, chunking changes, and embedding-model migrations propagate through the index. Validate these lifecycle requirements for the selected data sources.

## Security and data access

The repository includes identity and access components intended to support controlled access to enterprise knowledge. Relevant concepts include OIDC, RBAC, ABAC, subscription scopes, document ACLs, and server-side retrieval filters.

A secure RAG design must enforce authorization before retrieved content reaches the LLM context. It must also consider caches, logs, traces, exports, background ingestion jobs, administrative endpoints, and integrations. Filtering only the final answer is insufficient because unauthorized source content may already have entered the model context.

Before using real customer, confidential, personal, or regulated data, validate at least the following:

- Authentication, token validation, session handling, and OIDC group mapping.
- Tenant and subscription isolation across every relevant API and retrieval path.
- Document-level ACLs and classification enforcement.
- Cache keys and cached results scoped to the correct identity and authorization context.
- Administrative boundaries and privilege escalation resistance.
- Prompt injection and untrusted document handling.
- PII handling, logging redaction, retention, and deletion.
- TLS certificate validation and service-to-service authentication.
- Secrets management, encryption, backup, and restore procedures.

Security controls in the codebase are not a security certification. Perform threat modeling, adversarial testing, and an independent security review before production use.

## Technology stack

| Layer | Technologies represented in the repository |
|---|---|
| Language and runtime | Python 3.12 |
| API | FastAPI |
| Workflow orchestration | LangGraph |
| Search and vector storage | OpenSearch |
| Embeddings | Jina integration |
| LLM integrations | OpenAI, Amazon Bedrock, Ollama |
| Application data | PostgreSQL |
| Cache and rate limiting | Redis |
| Identity | Local authentication and Keycloak / OIDC integration |
| Observability | Langfuse, Logfire |
| Batch workflows | Apache Airflow |
| Agent and tool protocols | MCP and A2A components |
| Containers and orchestration | Docker, Docker Compose, Kubernetes, Kustomize |
| Testing | Pytest |

## Quick start with Docker Compose

### Prerequisites

- Docker Desktop or Docker Engine with Docker Compose v2.
- At least 8 GB RAM available to Docker is recommended for the full local profile.
- An OpenAI API key or configured AWS Bedrock access.
- A Jina API key for embeddings, unless another supported embedding path is configured.
- On Docker Desktop for Windows, OpenSearch may require `vm.max_map_count=262144` in the Docker WSL environment.

### 1. Configure environment

```bash
cp .env.example .env
```

Set the required values for the provider and local identity configuration. For example:

```dotenv
OPENAI_API_KEY=replace-with-your-key
JINA_API_KEY=replace-with-your-key
IAM__JWT_SECRET=replace-with-a-random-secret-at-least-32-characters
IAM__SEED_DEFAULT_PASSWORD=replace-with-a-strong-first-login-password
```

Generate a JWT secret rather than reusing a password:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Never commit `.env` files or place credentials in source control.

### 2. Start the local stack

```bash
docker compose --profile local up -d --build
docker compose --profile local ps
```

The local profile adds PostgreSQL, Redis, and Keycloak. OpenSearch and the API are part of the default stack.

### 3. Open the application

- Admin console: <http://localhost:8000/admin>
- API health: <http://localhost:8000/api/v1/health>
- API documentation: <http://localhost:8000/docs> when enabled by configuration
- OpenSearch Dashboards: <http://localhost:5601>
- Keycloak: <http://localhost:8081>

Sign in using the configured seeded administrator credentials. Change the initial password immediately.

### 4. Stop the stack

```bash
docker compose --profile local down
```

To remove local persistent data as well:

```bash
docker compose --profile local down -v
```

The second command deletes local database, cache, and OpenSearch volumes. Do not use it if you need to retain local data.

For the full walkthrough, see [docs/RUNBOOK_LOCAL_DOCKER_DESKTOP.md](docs/RUNBOOK_LOCAL_DOCKER_DESKTOP.md).

## API surface

The primary API routes are registered in `src/routers/`. Confirm the live OpenAPI schema for exact request and response models in the version you deploy.

| Area | Main route family |
|---|---|
| Authentication | `/api/v1/auth/*` |
| Standard RAG | `/api/v1/ask`, `/api/v1/stream` |
| Agentic RAG | `/api/v1/ask-agentic` |
| Hybrid search | `/api/v1/hybrid-search/` |
| Ingestion | `/api/v1/ingest/*` |
| Administration | `/api/v1/admin/*` |
| FinOps | `/api/v1/finops/*` |
| Health | `/api/v1/health` |
| MCP | `/mcp` |

## Repository structure

```text
.
├── src/
│   ├── routers/              API endpoints
│   ├── services/
│   │   ├── agents/           LangGraph workflows and agent nodes
│   │   ├── embeddings/       Embedding provider integration
│   │   ├── indexing/         Chunking and indexing
│   │   ├── opensearch/       Search client and query construction
│   │   ├── openai_llm/       OpenAI provider integration
│   │   ├── bedrock_llm/      Amazon Bedrock provider integration
│   │   └── ollama/           Ollama provider integration
│   ├── ingestion/            File validation, parsing and ingestion
│   ├── iam/                  Authentication, RBAC, ABAC and access context
│   ├── security/             Gateway, guards, PII and rate limiting
│   ├── finops/               Usage metering and budget controls
│   └── mcp_server/           MCP server and tools
├── config/                   IAM, ABAC, Keycloak and FinOps configuration
├── data/                     Sample/demo data and client drop structure
├── deployment/               Kubernetes and Kustomize resources
├── airflow/                  Optional Airflow ingestion workflows
├── tests/                    Unit, API, integration and security tests
├── docs/                     Architecture and operational documentation
├── compose.yml
├── Dockerfile
└── pyproject.toml
```

## Development and testing

The project targets Python 3.12. Install dependencies using `uv`:

```bash
uv sync --dev
```

Run the test suite:

```bash
uv run pytest -q
```

Run selected suites:

```bash
uv run pytest tests/unit -q
uv run pytest tests/api -q
uv run pytest tests/gsaral -q
uv run pytest tests/integration -q
```

Run lint checks if configured in your environment:

```bash
uv run ruff check .
```

Some tests require external services or test fixtures. Start the relevant dependencies before running integration tests. A successful test collection is not the same as a successful full integration run. Record the command, environment, and pass/fail counts when publishing test results.

## Deployment

- Local Docker Compose: [docs/RUNBOOK_LOCAL_DOCKER_DESKTOP.md](docs/RUNBOOK_LOCAL_DOCKER_DESKTOP.md)
- Kubernetes / Kustomize: [docs/RUNBOOK_KUBERNETES.md](docs/RUNBOOK_KUBERNETES.md)
- Deployment guide: [deployment/DEPLOYMENT_GUIDE.md](deployment/DEPLOYMENT_GUIDE.md)

The repository contains multiple generations of Kubernetes manifests and CI/CD workflows. Verify which deployment path your environment uses before applying manifests. The Kustomize overlays are the documented path for the current framework. Review `.github/workflows/cd.yml` before relying on it for automated production deployment.

## Production-readiness checklist

Before processing real customer or regulated data:

- Replace demo credentials and rotate any credential that may have been committed, shared, or included in an archive.
- Use a secrets manager or Kubernetes external-secrets integration. Do not store production secrets in Git or ConfigMaps.
- Configure TLS and certificate validation for OpenSearch and all service-to-service traffic.
- Enable and configure OpenSearch authentication and authorization. The local Compose configuration disables the OpenSearch security plugin for development convenience.
- Review network exposure for OpenSearch, Dashboards, Keycloak, API, and Airflow. Do not expose internal administration ports publicly.
- Validate tenant isolation, document ACLs, classification, OIDC group mapping, administrator boundaries, and cache scoping with adversarial tests.
- Review proxy trust, CORS, CSP, rate limits, request size limits, log redaction, and retention policies.
- Verify database backups, restore procedures, encryption at rest, key rotation, and disaster recovery.
- Add dependency scanning, image scanning, SBOM generation, and container signing to CI/CD.
- Define operational SLOs, dashboards, alerting, incident ownership, and capacity limits.
- Run an independent penetration test and privacy / data-flow review.

See [docs/PROJECT_EVALUATION.md](docs/PROJECT_EVALUATION.md) for the repository review and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design details.

## Roadmap

Recommended improvements for evolving the reference implementation toward a more mature enterprise platform:

1. Establish repeatable CI with deterministic unit, API, and integration test environments.
2. Add a versioned RAG evaluation pipeline for retrieval relevance, groundedness, answer correctness, and citation quality.
3. Add ingestion lifecycle management for document updates, deletion propagation, parser versioning, and embedding migrations.
4. Strengthen production OpenSearch security and validate tenant isolation end to end.
5. Add queue-backed asynchronous ingestion for large documents and high-volume workloads.
6. Add explicit human approval workflows for sensitive or consequential agent actions.
7. Improve tenant-aware caching, conversational memory controls, and trace / run replay where required by use cases.
8. Add operational SLOs, dashboards, alerting, backup and restore drills, and cost attribution validation.
9. Expand domain onboarding examples with reusable configuration packs and evaluation datasets.

The roadmap is a set of recommended next steps. Items should be treated as planned until implemented, tested, and documented.

## Who this platform is for

- **AI engineers** building RAG and agentic knowledge applications.
- **Solution architects** designing reusable enterprise AI application foundations.
- **Forward Deployed Engineers (FDEs)** adapting AI systems to customer data, workflows, security policies, and business outcomes.
- **Platform and DevOps teams** deploying and operating AI knowledge services.
- **Organizations** that want to build multiple domain-specific assistants on a shared technical foundation.

## Project positioning

GSaralCloud Reusable Enterprise Agentic RAG Platform is intended to serve as a common foundation for multiple business-specific RAG applications. Its value is in combining reusable retrieval and orchestration capabilities with enterprise-oriented access controls, usage governance, observability, and deployment components.

A successful customer implementation still requires domain discovery, data assessment, integration design, security validation, retrieval evaluation, and operational readiness. The platform accelerates that work; it does not remove the need for it.

## License

See [LICENSE](LICENSE) and [NOTICE](NOTICE).
