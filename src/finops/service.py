"""FinOps service: budgets, tier model policy, ledger writes, reporting and recommendations."""

from __future__ import annotations

import hashlib
import logging
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import HTTPException
from sqlalchemy import case, func, select
from src.finops.meter import RequestMeter, load_pricing, start_meter, stop_meter
from src.iam.models import Subscription, UsageRecord, User
from src.iam.permissions import Permission
from src.iam.principal import Principal
from src.iam.store import get_store

logger = logging.getLogger(__name__)


def month_start(now: Optional[datetime] = None) -> datetime:
    now = now or datetime.now(timezone.utc)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


@dataclass
class BudgetStatus:
    subscription: Optional[str]
    sub_budget_usd: float
    sub_spent_usd: float
    sub_token_quota: int
    sub_tokens_used: int
    user_budget_usd: float
    user_spent_usd: float
    warning_ratio: float

    @property
    def exhausted_reason(self) -> Optional[str]:
        if self.sub_budget_usd > 0 and self.sub_spent_usd >= self.sub_budget_usd:
            return f"Monthly budget for subscription {self.subscription} is exhausted"
        if self.sub_token_quota > 0 and self.sub_tokens_used >= self.sub_token_quota:
            return f"Monthly token quota for subscription {self.subscription} is exhausted"
        if self.user_budget_usd > 0 and self.user_spent_usd >= self.user_budget_usd:
            return "Your personal monthly budget is exhausted"
        return None

    @property
    def warning(self) -> Optional[str]:
        msgs = []
        if self.sub_budget_usd > 0 and self.sub_spent_usd >= self.warning_ratio * self.sub_budget_usd:
            msgs.append(f"subscription at {self.sub_spent_usd / self.sub_budget_usd:.0%} of budget")
        if self.user_budget_usd > 0 and self.user_spent_usd >= self.warning_ratio * self.user_budget_usd:
            msgs.append(f"user at {self.user_spent_usd / self.user_budget_usd:.0%} of budget")
        return "; ".join(msgs) or None

    def as_dict(self) -> dict:
        return {
            "subscription": self.subscription,
            "subscription_budget_usd": self.sub_budget_usd,
            "subscription_spent_usd": round(self.sub_spent_usd, 4),
            "subscription_token_quota": self.sub_token_quota,
            "subscription_tokens_used": self.sub_tokens_used,
            "user_budget_usd": self.user_budget_usd,
            "user_spent_usd": round(self.user_spent_usd, 4),
            "warning": self.warning,
            "exhausted": self.exhausted_reason,
        }


def budget_status(principal: Principal, settings) -> BudgetStatus:
    sub_code = principal.primary_subscription
    since = month_start()
    with get_store().session() as s:
        sub = s.scalars(select(Subscription).where(Subscription.code == sub_code)).first() if sub_code else None
        sub_spent, sub_tokens = s.execute(
            select(
                func.coalesce(func.sum(UsageRecord.cost_usd), 0.0),
                func.coalesce(func.sum(UsageRecord.prompt_tokens + UsageRecord.completion_tokens), 0),
            ).where(UsageRecord.subscription_code == sub_code, UsageRecord.ts >= since)
        ).one()
        user_spent = s.execute(
            select(func.coalesce(func.sum(UsageRecord.cost_usd), 0.0)).where(
                UsageRecord.user_id == principal.user_id, UsageRecord.ts >= since
            )
        ).scalar_one()
        user = s.get(User, principal.user_id)
        user_budget = (
            user.monthly_budget_usd
            if user is not None and user.monthly_budget_usd is not None
            else (sub.per_user_monthly_budget_usd if sub else 0.0)
        )
    return BudgetStatus(
        subscription=sub_code,
        sub_budget_usd=float(sub.monthly_budget_usd if sub else 0.0),
        sub_spent_usd=float(sub_spent or 0),
        sub_token_quota=int(sub.monthly_token_quota if sub else 0),
        sub_tokens_used=int(sub_tokens or 0),
        user_budget_usd=float(user_budget or 0.0),
        user_spent_usd=float(user_spent or 0),
        warning_ratio=settings.finops.budget_warning_ratio,
    )


def resolve_model(principal: Principal, requested: Optional[str], settings) -> Optional[str]:
    """Apply the subscription's model policy (cost control + entitlement)."""
    sub = principal.subscriptions.get(principal.primary_subscription or "")
    if settings.provider == "bedrock":
        fallback = settings.bedrock.model_id
    else:
        fallback = settings.openai_model
    if principal.is_main_admin:
        return requested or (sub.default_model if sub and sub.default_model else fallback)
    if sub is None:
        return requested or fallback
    allowed = list(sub.allowed_models)
    if requested:
        if not principal.has(Permission.QUERY_CHOOSE_MODEL, sub.code) and requested != sub.default_model:
            raise HTTPException(403, f"Subscription {sub.code} does not allow choosing the model")
        if allowed and requested not in allowed:
            raise HTTPException(403, f"Model '{requested}' is not allowed for subscription {sub.code}: {allowed}")
        return requested
    default = sub.default_model or fallback
    # Provider switch safety: an OpenAI default is meaningless on Bedrock and vice versa.
    if settings.provider == "bedrock" and default.startswith("gpt-"):
        return fallback
    if settings.provider != "bedrock" and "." in default and ":" in default:
        return fallback
    return default


def clamp_top_k(principal: Principal, top_k: int) -> int:
    sub = principal.subscriptions.get(principal.primary_subscription or "")
    if principal.is_main_admin or sub is None:
        return top_k
    return max(1, min(top_k, sub.max_top_k))


def query_fingerprint(text: str) -> str:
    return hashlib.sha256((text or "").strip().lower().encode()).hexdigest()[:32]


def record_usage(
    principal: Optional[Principal], meter: RequestMeter, settings, *, request_id: str, latency_ms: int,
    status: str = "ok", query: str = "", trace_id: Optional[str] = None,
) -> float:
    pricing = load_pricing(settings.finops.pricing_file)
    cost = meter.cost_usd(pricing)
    try:
        with get_store().session() as s:
            s.add(
                UsageRecord(
                    request_id=request_id,
                    user_id=principal.user_id if principal else None,
                    user_code=principal.user_code if principal else None,
                    subscription_code=principal.primary_subscription if principal else None,
                    endpoint=meter.endpoint,
                    model=meter.primary_model,
                    prompt_tokens=meter.prompt_tokens,
                    completion_tokens=meter.completion_tokens,
                    embedding_tokens=meter.embedding_tokens,
                    llm_calls=len(meter.llm_calls),
                    cache_hit=meter.cache_hit,
                    latency_ms=latency_ms,
                    cost_usd=cost,
                    status=status,
                    query_fingerprint=query_fingerprint(query) if query else "",
                    trace_id=trace_id,
                )
            )
    except Exception as e:
        logger.error(f"FinOps ledger write failed: {e}")
    return cost


class FinOpsContext:
    def __init__(self, meter: RequestMeter, budget: Optional[BudgetStatus]):
        self.meter = meter
        self.budget = budget
        self.status = "ok"
        self.query = ""
        self.trace_id: Optional[str] = None
        self.cost_usd = 0.0

    def response_headers(self) -> dict:
        headers = {"X-Request-Cost-USD": f"{self.cost_usd:.6f}"}
        if self.budget and self.budget.warning:
            headers["X-Budget-Warning"] = self.budget.warning
        return headers


@asynccontextmanager
async def metered_request(principal: Principal, endpoint: str, settings, request_id: str = "", query: str = ""):
    """Budget gate + meter for one request. Writes the ledger row on exit (success or failure)."""
    status = None
    if settings.finops.enabled and not principal.is_main_admin:
        status = budget_status(principal, settings)
        reason = status.exhausted_reason
        if reason and settings.finops.enforcement == "hard":
            raise HTTPException(status_code=402, detail=f"{reason}. Contact your subscription admin.")
    meter, token = start_meter(endpoint)
    ctx = FinOpsContext(meter, status)
    ctx.query = query
    start = time.perf_counter()
    try:
        yield ctx
    except Exception:
        ctx.status = "error"
        raise
    finally:
        stop_meter(token)
        if settings.finops.enabled:
            ctx.cost_usd = record_usage(
                principal, meter, settings, request_id=request_id,
                latency_ms=int((time.perf_counter() - start) * 1000), status=ctx.status,
                query=ctx.query, trace_id=ctx.trace_id,
            )


# ── Reporting ────────────────────────────────────────────────────────────────
def usage_summary(subscriptions: Optional[list[str]], days: int = 30) -> dict:
    since = datetime.now(timezone.utc) - timedelta(days=days)
    with get_store().session() as s:
        base = select(UsageRecord).where(UsageRecord.ts >= since)
        cond = [UsageRecord.ts >= since]
        if subscriptions is not None:
            cond.append(UsageRecord.subscription_code.in_(subscriptions))

        def grouped(col):
            rows = s.execute(
                select(
                    col,
                    func.count(UsageRecord.id),
                    func.coalesce(func.sum(UsageRecord.cost_usd), 0.0),
                    func.coalesce(func.sum(UsageRecord.prompt_tokens), 0),
                    func.coalesce(func.sum(UsageRecord.completion_tokens), 0),
                    func.coalesce(func.sum(case((UsageRecord.cache_hit.is_(True), 1), else_=0)), 0),
                    func.coalesce(func.avg(UsageRecord.latency_ms), 0),
                )
                .where(*cond)
                .group_by(col)
                .order_by(func.sum(UsageRecord.cost_usd).desc())
            ).all()
            return [
                {
                    "key": r[0],
                    "requests": int(r[1]),
                    "cost_usd": round(float(r[2]), 4),
                    "prompt_tokens": int(r[3]),
                    "completion_tokens": int(r[4]),
                    "cache_hit_rate": round(int(r[5]) / int(r[1]), 3) if r[1] else 0.0,
                    "avg_latency_ms": int(r[6] or 0),
                }
                for r in rows
            ]

        totals = grouped(func.coalesce(UsageRecord.subscription_code, "NONE"))
        by_user = grouped(UsageRecord.user_code)[:50]
        by_model = grouped(UsageRecord.model)
        by_endpoint = grouped(UsageRecord.endpoint)
        day_col = func.date(UsageRecord.ts)
        daily = [
            {"day": str(d), "cost_usd": round(float(c), 4), "requests": int(n)}
            for d, c, n in s.execute(
                select(day_col, func.sum(UsageRecord.cost_usd), func.count(UsageRecord.id))
                .where(*cond)
                .group_by(day_col)
                .order_by(day_col)
            ).all()
        ]
        _ = base
    return {
        "window_days": days,
        "by_subscription": totals,
        "by_user": by_user,
        "by_model": by_model,
        "by_endpoint": by_endpoint,
        "daily": daily,
        "total_cost_usd": round(sum(t["cost_usd"] for t in totals), 4),
        "total_requests": sum(t["requests"] for t in totals),
    }


def recommendations(subscriptions: Optional[list[str]], settings, days: int = 30) -> list[dict]:
    """Rule-based cost optimisation advice derived from the ledger."""
    pricing = load_pricing(settings.finops.pricing_file)
    downgrade = pricing.get("downgrade_map", {}) or {}
    llm_prices = pricing.get("llm", {})
    summary = usage_summary(subscriptions, days)
    recs: list[dict] = []
    if summary["total_requests"] == 0:
        return [{"severity": "info", "title": "No usage yet", "detail": "Recommendations appear after traffic is recorded."}]

    since = datetime.now(timezone.utc) - timedelta(days=days)
    with get_store().session() as s:
        cond = [UsageRecord.ts >= since]
        if subscriptions is not None:
            cond.append(UsageRecord.subscription_code.in_(subscriptions))
        dup_rows = s.execute(
            select(UsageRecord.query_fingerprint, func.count(UsageRecord.id), func.sum(UsageRecord.cost_usd))
            .where(*cond, UsageRecord.query_fingerprint != "", UsageRecord.cache_hit.is_(False))
            .group_by(UsageRecord.query_fingerprint)
            .having(func.count(UsageRecord.id) > 2)
        ).all()
        subs = {x.code: x for x in s.scalars(select(Subscription)).all()}

    repeat_cost = sum(float(r[2] or 0) for r in dup_rows)
    if repeat_cost > 0:
        recs.append({
            "severity": "high" if repeat_cost > 0.1 * summary["total_cost_usd"] else "medium",
            "title": "Repeated questions are being paid for again",
            "detail": f"{len(dup_rows)} questions were asked 3+ times without a cache hit (≈${repeat_cost:.2f}). "
                      "Increase REDIS__TTL_HOURS, enable a semantic cache, or publish an FAQ answer set.",
            "estimated_monthly_saving_usd": round(repeat_cost * 30 / days * 0.8, 2),
        })

    for row in summary["by_model"]:
        model = row["key"] or ""
        cheaper = downgrade.get(model)
        if cheaper and row["cost_usd"] > 0:
            p_from, p_to = llm_prices.get(model, {}), llm_prices.get(cheaper, {})
            if p_from and p_to:
                ratio = (p_to.get("input", 0) + p_to.get("output", 0)) / max(1e-9, p_from.get("input", 0) + p_from.get("output", 0))
                saving = row["cost_usd"] * (1 - ratio) * 30 / days
                recs.append({
                    "severity": "medium",
                    "title": f"Route simple queries from {model} to {cheaper}",
                    "detail": f"{model} cost ${row['cost_usd']:.2f} over {days} days. Use {cheaper} as the default and keep "
                              f"{model} for agentic/complex queries only (subscription default_model).",
                    "estimated_monthly_saving_usd": round(saving * 0.6, 2),
                })

    for row in summary["by_subscription"]:
        if row["requests"] >= 20 and row["cache_hit_rate"] < 0.1:
            recs.append({
                "severity": "low",
                "title": f"Low cache hit rate in {row['key']} ({row['cache_hit_rate']:.0%})",
                "detail": "Users rarely repeat exact questions. Consider semantic caching or query normalisation.",
            })
        sub = subs.get(row["key"])
        if sub and sub.monthly_budget_usd:
            projected = row["cost_usd"] * 30 / days
            if projected > sub.monthly_budget_usd:
                recs.append({
                    "severity": "high",
                    "title": f"{row['key']} projected to exceed its monthly budget",
                    "detail": f"Projected ${projected:.2f} vs budget ${sub.monthly_budget_usd:.2f}. Lower max_top_k, "
                              "restrict allowed_models, or raise the budget.",
                })
        avg_prompt = row["prompt_tokens"] / row["requests"] if row["requests"] else 0
        if avg_prompt > 6000:
            recs.append({
                "severity": "medium",
                "title": f"Large prompts in {row['key']} (avg {avg_prompt:.0f} tokens)",
                "detail": "Reduce top_k / chunk size or add a reranker so fewer, better chunks reach the LLM.",
            })

    if summary["by_user"]:
        top = summary["by_user"][0]
        share = top["cost_usd"] / summary["total_cost_usd"] if summary["total_cost_usd"] else 0
        if share > 0.4 and summary["total_cost_usd"] > 1:
            recs.append({
                "severity": "medium",
                "title": f"User {top['key']} drives {share:.0%} of spend",
                "detail": "Check for automation/abuse; set a per-user monthly budget in the Admin UI.",
            })

    if not recs:
        recs.append({"severity": "info", "title": "Spend looks healthy", "detail": "No optimisation opportunities detected."})
    return recs
