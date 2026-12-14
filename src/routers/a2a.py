from __future__ import annotations

import logging
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, Request
from src.finops.service import metered_request, resolve_model
from src.iam.deps import require
from src.iam.permissions import Permission
from src.iam.principal import Principal
from src.security.guard import enforce_input_guard
from src.services.a2a.models import (
    AgentCapabilities,
    AgentCard,
    AgentSkill,
    Artifact,
    Part,
    Task,
    TaskSendParams,
    TaskStatus,
)

logger = logging.getLogger(__name__)
router = APIRouter(tags=["a2a"])


@router.get("/.well-known/agent.json", response_model=AgentCard)
async def get_agent_card(request: Request) -> AgentCard:
    base_url = str(request.base_url).rstrip("/")
    return AgentCard(
        name="ArXiv RAG Agent",
        description="Answers questions about CS/AI/ML arXiv papers using hybrid search and LLMs.",
        url=f"{base_url}/a2a/tasks/send",
        version="1.0.0",
        capabilities=AgentCapabilities(),
        skills=[
            AgentSkill(
                id="arxiv-qa",
                name="ArXiv Paper Q&A",
                description="Answer natural language questions about recent CS/AI/ML research papers.",
            )
        ],
    )


@router.post("/a2a/tasks/send", response_model=Task)
async def send_task(
    params: TaskSendParams, request: Request, principal: Principal = Depends(require(Permission.QUERY_ASK))
) -> Task:
    query = " ".join(p.text for p in params.message.parts if p.type == "text")
    logger.info("A2A task received: task_id=%s query_len=%d", params.id, len(query))
    enforce_input_guard(query, principal, request)
    settings = request.app.state.settings
    async with metered_request(principal, "a2a", settings, getattr(request.state, "request_id", ""), query):
        return await _send_task_impl(params, request, principal, query, settings)


async def _send_task_impl(params: TaskSendParams, request: Request, principal: Principal, query: str, settings) -> Task:
    # Uses the shared (metered) LLM client and the caller's tier model policy.
    llm_client = request.app.state.llm_client

    # Retrieve chunks via OpenSearch (reuses shared infra)
    embeddings_service = request.app.state.embeddings_service
    opensearch_client = request.app.state.opensearch_client

    query_embedding = await embeddings_service.embed_query(query)
    search_results = opensearch_client.search_unified(
        query=query,
        query_embedding=query_embedding,
        size=5,
        use_hybrid=True,
    )

    chunks: List[Dict[str, Any]] = search_results.get("hits", [])
    logger.info("A2A retrieved %d chunks for OpenAI generation", len(chunks))

    result = await llm_client.generate_rag_answer(
        query=query,
        chunks=chunks,
        model=resolve_model(principal, None, settings),
    )

    return Task(
        id=params.id,
        status=TaskStatus(state="completed"),
        artifacts=[Artifact(parts=[Part(text=result["answer"])])],
    )
