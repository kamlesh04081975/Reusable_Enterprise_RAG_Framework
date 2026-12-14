"""Test doubles for the GSaralCloud layer.

FakeOpenSearchLowLevel *executes* the OpenSearch query DSL produced by the real OpenSearchClient
(bool/term/terms/range/exists/multi_match/knn-with-filter/hybrid). Tests therefore exercise the
production security-trimming code paths rather than a mock of them.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

from src.services.opensearch.client import OpenSearchClient


def _get(doc: dict, field: str):
    return doc.get(field.split(".")[0] if field.endswith(".keyword") else field)


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", (text or "").lower()))


def _cos(a, b) -> float:
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(x * x for x in b)) or 1.0
    return sum(x * y for x, y in zip(a, b, strict=False)) / (na * nb)


class FakeOpenSearchLowLevel:
    def __init__(self):
        self.docs: dict[str, dict] = {}
        self._mapping: dict = {}
        self.last_bodies: list[dict] = []
        outer = self

        class _Indices:
            def exists(self, index):
                return bool(outer._mapping)

            def create(self, index, body):
                outer._mapping = body

            def delete(self, index):
                outer._mapping = {}

            def get_mapping(self, index):
                return {index: {"mappings": outer._mapping.get("mappings", {})}}

            def put_mapping(self, index, body):
                outer._mapping.setdefault("mappings", {}).setdefault("properties", {}).update(body["properties"])

        self.indices = _Indices()

        class _Ingest:
            def get_pipeline(self, id):
                raise KeyError(id)

        class _Transport:
            def perform_request(self, *a, **k):
                return {"acknowledged": True}

        self.ingest = _Ingest()
        self.transport = _Transport()

    # ── query evaluation ────────────────────────────────────────────────────
    def matches(self, doc: dict, q: dict) -> bool:
        return self.score(doc, q) is not None

    def score(self, doc: dict, q: dict):
        (kind, body), = q.items()
        if kind == "match_all":
            return 1.0
        if kind == "term":
            (f, v), = body.items()
            actual = _get(doc, f)
            ok = (v in actual) if isinstance(actual, list) else actual == v
            return 1.0 if ok else None
        if kind == "terms":
            (f, vals), = body.items()
            actual = _get(doc, f)
            actual = actual if isinstance(actual, list) else [actual]
            return 1.0 if set(actual) & set(vals) else None
        if kind == "range":
            (f, cond), = body.items()
            actual = _get(doc, f)
            if actual is None:
                return None
            for op, v in cond.items():
                if (op == "lte" and not actual <= v) or (op == "gte" and not actual >= v) or (op == "lt" and not actual < v) or (op == "gt" and not actual > v):
                    return None
            return 1.0
        if kind == "exists":
            return 1.0 if _get(doc, body["field"]) not in (None, [], "") else None
        if kind == "multi_match":
            qt = _tokens(body["query"])
            hay = set()
            for f in body["fields"]:
                hay |= _tokens(str(_get(doc, f.split("^")[0]) or ""))
            overlap = len(qt & hay)
            return float(overlap) if overlap else None
        if kind == "knn":
            (f, spec), = body.items()
            if "filter" in spec and not self.matches(doc, spec["filter"]):
                return None
            return _cos(spec["vector"], doc.get(f, [])) + 1.0
        if kind == "bool":
            total = 0.0
            for clause in body.get("must", []):
                s = self.score(doc, clause)
                if s is None:
                    return None
                total += s
            for clause in body.get("filter", []):
                if not self.matches(doc, clause):
                    return None
            for clause in body.get("must_not", []):
                if self.matches(doc, clause):
                    return None
            should = body.get("should", [])
            if should:
                hits = [self.score(doc, c) for c in should]
                n = sum(1 for h in hits if h is not None)
                if n < body.get("minimum_should_match", 1 if not body.get("must") else 0):
                    return None
                total += sum(h for h in hits if h is not None)
            return total or 1.0
        if kind == "hybrid":
            scores = [self.score(doc, sub) for sub in body["queries"]]
            if all(s is None for s in scores):
                return None
            return sum(s for s in scores if s is not None)
        raise NotImplementedError(kind)

    def search(self, index, body, params=None):
        self.last_bodies.append(body)
        if "aggs" in body:
            counts: dict[str, int] = {}
            for d in self.docs.values():
                counts[d.get("subscription_tier") or "UNASSIGNED"] = counts.get(d.get("subscription_tier") or "UNASSIGNED", 0) + 1
            return {"aggregations": {"tiers": {"buckets": [{"key": k, "doc_count": v} for k, v in counts.items()]}}, "hits": {"total": {"value": 0}, "hits": []}}
        scored = []
        for _id, d in self.docs.items():
            s = self.score(d, body["query"])
            if s is not None:
                scored.append((s, _id, d))
        scored.sort(key=lambda x: -x[0])
        size = body.get("size", 10)
        hits = [{"_id": _id, "_score": s, "_source": {k: v for k, v in d.items() if k != "embedding"}} for s, _id, d in scored[:size]]
        return {"hits": {"total": {"value": len(scored)}, "hits": hits}}

    def delete_by_query(self, index, body, refresh=False):
        doomed = [k for k, d in self.docs.items() if self.matches(d, body["query"])]
        for k in doomed:
            del self.docs[k]
        return {"deleted": len(doomed)}

    def count(self, index):
        return {"count": len(self.docs)}


class FakeOpenSearchClient(OpenSearchClient):
    def __init__(self, settings):
        self.host = "fake"
        self.settings = settings
        self.index_name = "test-chunks"
        self.client = FakeOpenSearchLowLevel()
        self.knn_supports_filter = True
        self._n = 0

    def health_check(self) -> bool:
        return True

    def bulk_index_chunks(self, chunks):
        for c in chunks:
            self._n += 1
            doc = dict(c["chunk_data"])
            doc["embedding"] = c["embedding"]
            self.client.docs[f"d{self._n}"] = doc
        return {"success": len(chunks), "failed": 0}


class FakeEmbeddings:
    dim = 16

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * self.dim
        for tok in _tokens(text):
            h = int(hashlib.md5(tok.encode()).hexdigest(), 16)
            v[h % self.dim] += 1.0
        return v

    async def embed_query(self, query: str):
        return self._vec(query)

    async def embed_passages(self, texts, batch_size: int = 100):
        return [self._vec(t) for t in texts]


class FakeLLM:
    def __init__(self):
        self.calls: list[dict] = []

    def get_langchain_model(self, model: str = "", temperature: float = 0.0):
        raise NotImplementedError

    async def generate_rag_answer(self, query: str, chunks: list, model: str = "", **kwargs) -> dict[str, Any]:
        self.calls.append({"query": query, "chunks": chunks, "model": model})
        ids = sorted({c.get("doc_id") or c.get("arxiv_id") for c in chunks})
        return {"answer": "ANSWER from " + ",".join(ids), "sources": [], "usage": {"prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200}}

    async def generate_rag_answer_stream(self, query: str, chunks: list, model: str = ""):
        yield {"response": "streamed answer"}
        yield {"done": True}
