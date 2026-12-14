# Changelog

## 0.2.3 — 2026-12-11
- Fix: client documents were shown as non-existent `https://arxiv.org/pdf/gold-….pdf` links (agentic RAG
  sources, LLM client sources, Telegram). New `src/services/sources.py`: genuine arXiv IDs keep arXiv links,
  client documents show as `doc://<TIER>/<file name>`. Tests: `tests/gsaral/test_sources.py`.

## 0.2.2 — 2026-12-11
- Fix (base-repo bug): `RAGTracer.trace_generation` swallowed exceptions raised during the LLM call and
  re-yielded, so every OpenAI failure (expired key, quota, timeout) was logged as
  "generator didn't stop after throw()". The original error now propagates and is logged.
  Regression test: `tests/gsaral/test_tracer.py`.

## 0.2.1 — 2026-12-11
**Fix: API hung on Docker Desktop / Kubernetes ("Thinking…" forever, `/health` empty, zombie process).**
- Root cause: with 4 uvicorn workers on PostgreSQL, every worker ran `CREATE TABLE` for the IAM tables at the
  same time. PostgreSQL rejected the duplicates (`pg_type_typname_nsp_index`), workers crashed at startup and the
  uvicorn parent waited on them forever. Reproduced 4/5 fresh starts with 0.2.0; 15/15 succeed with 0.2.1.
- `src/iam/store.py`: table creation + seeding run once under a PostgreSQL advisory lock (works across
  workers and Kubernetes pods); file lock for SQLite.
- `compose.yml`: `init: true` (tini reaps dead processes, `restart` always works); longer health-check grace.
- `src/routers/ping.py`: OpenAI health probe bounded to 5 s.
- `src/config.py`, `.env.example`: OpenAI timeout 300 s → 60 s (45 s in the example).
- Admin UI: requests abort after 90 s with a clear error; Ask shows elapsed seconds.

## 0.2.0 — 2026-12-10
Initial GSaralCloud layer: SSO, RBAC/ABAC, subscriptions, FinOps, ingestion, admin UI, Kubernetes.
