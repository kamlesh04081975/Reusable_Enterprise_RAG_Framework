## 0.2.2 — 2026-12-13
**Documentation and repository hygiene.**
- Reworked the root README with setup, architecture, domain onboarding, testing, deployment, and production-readiness guidance.
- Added `docs/ARCHITECTURE.md` and `docs/PROJECT_EVALUATION.md`.
- Added a placeholder-only `.env.example` and expanded `.gitignore` for local environment files.
- Excluded local `.env` files and the credential-marked legacy Kubernetes guide from the distributable archive.
- No application runtime code or API behavior was changed in this review package.

# Changelog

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
