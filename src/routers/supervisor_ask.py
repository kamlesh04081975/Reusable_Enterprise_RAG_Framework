from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Request
from src.finops.service import metered_request
from src.iam.deps import require
from src.iam.permissions import Permission
from src.iam.principal import Principal
from src.schemas.api.ask import AskRequest
from src.security.guard import enforce_input_guard
from src.services.agents.supervisor_agent import SupervisorAgent, SupervisorResult

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1", tags=["supervisor"])


@router.post("/ask-supervisor")
async def ask_supervisor(
    body: AskRequest, request: Request, principal: Principal = Depends(require(Permission.QUERY_ASK))
) -> dict:
    supervisor: SupervisorAgent = request.app.state.supervisor_agent
    logger.info("Supervisor ask: query_len=%d", len(body.query))
    enforce_input_guard(body.query, principal, request)
    settings = request.app.state.settings
    async with metered_request(principal, "ask_supervisor", settings, getattr(request.state, "request_id", ""), body.query):
        result: SupervisorResult = await supervisor.ask(query=body.query)

    return {
        "query": body.query,
        "answer": result.answer,
        "intent": result.intent,
        "routed_to": result.routed_to,
        "sources": result.sources,
    }
