"""Request-level guard wiring (prompt-injection screening + audit)."""

from __future__ import annotations

from fastapi import HTTPException, Request
from src.iam.principal import Principal
from src.iam.service import write_audit
from src.security.pii import redact_pii
from src.security.prompt_guard import screen_input


def enforce_input_guard(query: str, principal: Principal, request: Request) -> None:
    settings = request.app.state.settings
    if not settings.security.prompt_guard_enabled:
        return
    result = screen_input(query, settings.security.prompt_guard_mode)
    if not result.flagged:
        return
    write_audit(
        action="guard.prompt_injection",
        decision="deny" if result.blocked else "info",
        principal=principal,
        resource=request.url.path,
        reason=",".join(result.findings),
        request_id=getattr(request.state, "request_id", ""),
        details={"query_excerpt": redact_pii(query[:200])},
    )
    if result.blocked:
        raise HTTPException(
            status_code=400,
            detail="Your request was blocked by the security policy (possible prompt injection). "
            "Please rephrase your question.",
        )
