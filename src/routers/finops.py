"""FinOps API: my budget, usage by subscription/user/model, cost-optimisation recommendations."""

from __future__ import annotations

from typing import Optional

import anyio
from fastapi import APIRouter, HTTPException, Query, Request
from src.finops.service import budget_status, recommendations, usage_summary
from src.iam.deps import PrincipalDep
from src.iam.permissions import Permission

router = APIRouter(prefix="/api/v1/finops", tags=["finops"])


def _scope(principal, subscription: Optional[str]) -> Optional[list[str]]:
    """None = all subscriptions (platform FinOps); otherwise the allowed list."""
    if principal.has(Permission.PLATFORM_VIEW_FINOPS):
        return [subscription.upper()] if subscription else None
    allowed = set(principal.subscriptions_with(Permission.SUB_VIEW_FINOPS))
    if not allowed:
        raise HTTPException(403, "No FinOps scope")
    if subscription:
        if subscription.upper() not in allowed:
            raise HTTPException(403, f"No FinOps access to {subscription.upper()}")
        return [subscription.upper()]
    return sorted(allowed)


@router.get("/me")
async def my_budget(principal: PrincipalDep, request: Request) -> dict:
    status = await anyio.to_thread.run_sync(budget_status, principal, request.app.state.settings)
    return status.as_dict()


@router.get("/usage")
async def usage(principal: PrincipalDep, subscription: Optional[str] = None, days: int = Query(30, ge=1, le=365)) -> dict:
    scope = _scope(principal, subscription)
    return await anyio.to_thread.run_sync(usage_summary, scope, days)


@router.get("/recommendations")
async def recs(principal: PrincipalDep, request: Request, subscription: Optional[str] = None, days: int = Query(30, ge=1, le=365)) -> dict:
    scope = _scope(principal, subscription)
    settings = request.app.state.settings
    items = await anyio.to_thread.run_sync(recommendations, scope, settings, days)
    return {"recommendations": items, "usd_to_inr": settings.finops.usd_to_inr}
