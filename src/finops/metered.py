"""Transparent metering proxies around the LLM and embeddings clients.

They are installed once at startup (src/main.py), so every existing call site — REST, streaming,
agents, supervisor, MCP, Telegram — is metered without code changes.
"""

from __future__ import annotations

import logging
from typing import Any, AsyncIterator, Dict, List

from src.finops.meter import UsageCallbackHandler, current_meter, estimate_tokens

logger = logging.getLogger(__name__)


class MeteredLLMClient:
    def __init__(self, inner, default_model: str = ""):
        self._inner = inner
        self._default_model = default_model

    def __getattr__(self, item):
        return getattr(self._inner, item)

    def get_langchain_model(self, model: str = "", temperature: float = 0.0):
        lc_model = self._inner.get_langchain_model(model, temperature)
        if UsageCallbackHandler is not None:
            try:
                existing = list(getattr(lc_model, "callbacks", None) or [])
                lc_model.callbacks = existing + [UsageCallbackHandler()]
            except Exception as e:
                logger.debug(f"Could not attach usage callback: {e}")
        return lc_model

    async def generate_rag_answer(self, query: str, chunks: List[Dict[str, Any]], model: str = "", **kwargs) -> Dict[str, Any]:
        result = await self._inner.generate_rag_answer(query=query, chunks=chunks, model=model, **kwargs)
        meter = current_meter()
        if meter is not None:
            usage = (result or {}).get("usage") or {}
            if usage:
                meter.add_llm(model or self._default_model, usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0))
            else:
                prompt = query + " ".join(str(c.get("chunk_text", "")) for c in chunks)
                meter.add_llm(model or self._default_model, estimate_tokens(prompt), estimate_tokens(str(result.get("answer", ""))), estimated=True)
        return result

    async def generate_rag_answer_stream(self, query: str, chunks: List[Dict[str, Any]], model: str = "") -> AsyncIterator[Dict[str, Any]]:
        full = []
        async for part in self._inner.generate_rag_answer_stream(query=query, chunks=chunks, model=model):
            if part.get("response"):
                full.append(part["response"])
            yield part
        meter = current_meter()
        if meter is not None:
            prompt = query + " ".join(str(c.get("chunk_text", "")) for c in chunks)
            meter.add_llm(model or self._default_model, estimate_tokens(prompt) + 150, estimate_tokens("".join(full)), estimated=True)


class MeteredEmbeddings:
    def __init__(self, inner, model_name: str = "jina-embeddings-v3"):
        self._inner = inner
        self._model_name = model_name

    def __getattr__(self, item):
        return getattr(self._inner, item)

    async def embed_query(self, query: str) -> List[float]:
        vector = await self._inner.embed_query(query)
        meter = current_meter()
        if meter is not None:
            meter.add_embedding(estimate_tokens(query), self._model_name)
        return vector

    async def embed_passages(self, texts: List[str], batch_size: int = 100) -> List[List[float]]:
        vectors = await self._inner.embed_passages(texts=texts, batch_size=batch_size)
        meter = current_meter()
        if meter is not None:
            meter.add_embedding(sum(estimate_tokens(t) for t in texts), self._model_name)
        return vectors
