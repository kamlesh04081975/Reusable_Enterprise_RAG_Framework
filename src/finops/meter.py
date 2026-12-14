"""Per-request cost metering.

A RequestMeter lives on a context variable for the duration of one API request. Every LLM / embedding
call made on behalf of that request adds to it — including calls deep inside LangGraph agents
(captured through a LangChain callback handler). At the end of the request the meter is priced and
written to the FinOps ledger (``finops_usage``).
"""

from __future__ import annotations

import contextvars
import logging
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

import yaml

logger = logging.getLogger(__name__)


@lru_cache(maxsize=4)
def load_pricing(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        logger.warning(f"Pricing file {p} not found; costs will be 0")
        return {"llm": {"default": {"input": 0, "output": 0}}, "embeddings": {"default": 0}}
    return yaml.safe_load(p.read_text()) or {}


@dataclass
class LLMCall:
    model: str
    prompt_tokens: int
    completion_tokens: int
    estimated: bool = False


@dataclass
class RequestMeter:
    endpoint: str = ""
    llm_calls: list[LLMCall] = field(default_factory=list)
    embedding_tokens: int = 0
    embedding_model: str = "jina-embeddings-v3"
    cache_hit: bool = False
    unknown_models: set[str] = field(default_factory=set)

    def add_llm(self, model: Optional[str], prompt_tokens: int, completion_tokens: int, estimated: bool = False) -> None:
        self.llm_calls.append(LLMCall(model or "unknown", int(prompt_tokens or 0), int(completion_tokens or 0), estimated))

    def add_embedding(self, tokens: int, model: Optional[str] = None) -> None:
        self.embedding_tokens += int(tokens or 0)
        if model:
            self.embedding_model = model

    @property
    def prompt_tokens(self) -> int:
        return sum(c.prompt_tokens for c in self.llm_calls)

    @property
    def completion_tokens(self) -> int:
        return sum(c.completion_tokens for c in self.llm_calls)

    @property
    def primary_model(self) -> str:
        if not self.llm_calls:
            return ""
        totals: dict[str, int] = {}
        for c in self.llm_calls:
            totals[c.model] = totals.get(c.model, 0) + c.prompt_tokens + c.completion_tokens
        return max(totals, key=totals.get)

    def cost_usd(self, pricing: dict) -> float:
        llm_prices = pricing.get("llm", {})
        default = llm_prices.get("default", {"input": 0, "output": 0})
        total = 0.0
        for c in self.llm_calls:
            price = llm_prices.get(c.model)
            if price is None:
                # tolerate provider prefixes / dated suffixes, e.g. gpt-4o-mini-2024-07-18
                candidates = [k for k in llm_prices if k != "default" and c.model.startswith(k)]
                price = llm_prices[max(candidates, key=len)] if candidates else None  # longest prefix wins
            if price is None:
                self.unknown_models.add(c.model)
                price = default
            total += c.prompt_tokens / 1e6 * price.get("input", 0) + c.completion_tokens / 1e6 * price.get("output", 0)
        emb_prices = pricing.get("embeddings", {})
        total += self.embedding_tokens / 1e6 * emb_prices.get(self.embedding_model, emb_prices.get("default", 0))
        if not self.cache_hit:
            total += float(pricing.get("per_request_overhead_usd", 0) or 0)
        return round(total, 8)


_meter: contextvars.ContextVar[Optional[RequestMeter]] = contextvars.ContextVar("finops_meter", default=None)


def current_meter() -> Optional[RequestMeter]:
    return _meter.get()


def start_meter(endpoint: str) -> tuple[RequestMeter, contextvars.Token]:
    meter = RequestMeter(endpoint=endpoint)
    return meter, _meter.set(meter)


def stop_meter(token: contextvars.Token) -> None:
    _meter.reset(token)


def estimate_tokens(text: str) -> int:
    """~4 chars/token heuristic for providers that do not return usage (streams, embeddings)."""
    return max(1, len(text or "") // 4)


# ── LangChain integration (agent nodes) ──────────────────────────────────────
try:
    from langchain_core.callbacks import BaseCallbackHandler

    class UsageCallbackHandler(BaseCallbackHandler):
        """Adds token usage of every LangChain chat-model call to the current request meter."""

        def on_llm_end(self, response: Any, **kwargs: Any) -> None:
            meter = current_meter()
            if meter is None:
                return
            try:
                out = response.llm_output or {}
                usage = out.get("token_usage") or out.get("usage") or {}
                model = out.get("model_name") or out.get("model_id") or ""
                prompt = usage.get("prompt_tokens") or usage.get("input_tokens")
                completion = usage.get("completion_tokens") or usage.get("output_tokens")
                if prompt is None:
                    for gens in response.generations or []:
                        for g in gens:
                            msg = getattr(g, "message", None)
                            um = getattr(msg, "usage_metadata", None) or {}
                            prompt = (prompt or 0) + int(um.get("input_tokens", 0))
                            completion = (completion or 0) + int(um.get("output_tokens", 0))
                            rm = getattr(msg, "response_metadata", None) or {}
                            model = model or rm.get("model_name") or rm.get("model_id") or ""
                meter.add_llm(model, prompt or 0, completion or 0)
            except Exception as e:  # metering must never break inference
                logger.debug(f"Usage callback failed: {e}")

except Exception:  # pragma: no cover - langchain not installed
    UsageCallbackHandler = None  # type: ignore
