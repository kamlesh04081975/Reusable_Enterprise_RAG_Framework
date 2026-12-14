from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from src.dependencies import AgenticRAGDep, LangfuseDep
from src.finops.service import metered_request, resolve_model
from src.iam.deps import authorize, require
from src.iam.permissions import Permission
from src.iam.principal import Principal
from src.security.guard import enforce_input_guard
from src.schemas.api.ask import AgenticAskResponse, AskRequest, FeedbackRequest, FeedbackResponse

router = APIRouter(prefix="/api/v1", tags=["agentic-rag"])


@router.post("/ask-agentic", response_model=AgenticAskResponse)
async def ask_agentic(
    request: AskRequest,
    http_request: Request,
    agentic_rag: AgenticRAGDep,
    principal: Principal = Depends(require(Permission.QUERY_AGENTIC)),
):
    """
    Agentic RAG endpoint with intelligent retrieval and query refinement.

    Features:
    - Decides if retrieval is needed
    - Grades document relevance
    - Rewrites queries if needed
    - Provides reasoning transparency

    The agent will automatically:
    1. Determine if the question requires research paper retrieval
    2. If needed, search for relevant papers
    3. Grade retrieved documents for relevance
    4. Rewrite the query if documents aren't relevant
    5. Generate an answer with citations

    Args:
        request: Question and parameters
        agentic_rag: Injected agentic RAG service

    Returns:
        Answer with sources and reasoning steps

    Raises:
        HTTPException: If processing fails
    """
    settings = http_request.app.state.settings
    sub = principal.primary_subscription
    # ABAC: tier feature flag "agentic" must be on (MainAdmin exempt)
    if not principal.is_main_admin and sub and not principal.subscriptions[sub].features.get("agentic", False):
        raise HTTPException(status_code=403, detail=f"Agentic RAG is not included in the {sub} subscription")
    authorize(principal, Permission.QUERY_AGENTIC, subscription=sub, request=http_request)
    enforce_input_guard(request.query, principal, http_request)
    request.model = resolve_model(principal, request.model, settings)
    try:
        async with metered_request(
            principal, "ask_agentic", settings, getattr(http_request.state, "request_id", ""), request.query
        ) as fin:
            result = await agentic_rag.ask(
                query=request.query,
                user_id=principal.user_code,
                model=request.model,
            )
            fin.trace_id = result.get("trace_id")

        response = AgenticAskResponse(
            query=result["query"],
            answer=result["answer"],
            sources=result.get("sources", []),
            chunks_used=request.top_k,
            search_mode="hybrid" if request.use_hybrid else "bm25",
            reasoning_steps=result.get("reasoning_steps", []),
            retrieval_attempts=result.get("retrieval_attempts", 0),
            rewritten_query=result.get("rewritten_query"),
            trace_id=result.get("trace_id"),
            guardrail_filter=result.get("guardrail_filter"),
            output_guardrail_filter=result.get("output_guardrail_filter"),
        )
        return JSONResponse(content=response.model_dump(), headers=fin.response_headers())

    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    except Exception:
        raise HTTPException(status_code=500, detail="Error processing question")


@router.post("/feedback", response_model=FeedbackResponse)
async def submit_feedback(
    request: FeedbackRequest,
    langfuse_tracer: LangfuseDep,
    principal: Principal = Depends(require(Permission.FEEDBACK_WRITE)),
) -> FeedbackResponse:
    """
    Submit user feedback for an agentic RAG response.

    This endpoint allows users to rate the quality of answers and provide
    optional comments. Feedback is tracked in Langfuse for continuous improvement.

    Args:
        request: Feedback data including trace_id, score, and optional comment
        langfuse_tracer: Injected Langfuse tracer service

    Returns:
        FeedbackResponse indicating success or failure

    Raises:
        HTTPException: If feedback submission fails
    """
    try:
        if not langfuse_tracer:
            raise HTTPException(
                status_code=503,
                detail="Langfuse tracing is disabled. Cannot submit feedback."
            )

        success = langfuse_tracer.submit_feedback(
            trace_id=request.trace_id,
            score=request.score,
            comment=request.comment,
        )

        if success:
            # Flush to ensure feedback is sent immediately
            langfuse_tracer.flush()

            return FeedbackResponse(
                success=True,
                message="Feedback recorded successfully"
            )
        else:
            raise HTTPException(
                status_code=500,
                detail="Failed to submit feedback to Langfuse"
            )

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Error submitting feedback")
