"""IAM database engine/session management (PostgreSQL in prod, SQLite allowed for local/tests)."""

from __future__ import annotations

import logging
import fcntl
from contextlib import contextmanager
from typing import Callable, Generator, Optional

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from src.iam.models import IamBase

logger = logging.getLogger(__name__)


class IAMStore:
    def __init__(self, url: str):
        self.url = url
        kwargs: dict = {"pool_pre_ping": True}
        if url.startswith("sqlite"):
            kwargs = {"connect_args": {"check_same_thread": False}}
            if url in ("sqlite://", "sqlite:///:memory:"):
                kwargs["poolclass"] = StaticPool
        self.engine: Engine = create_engine(url, **kwargs)
        if url.startswith("sqlite"):

            @event.listens_for(self.engine, "connect")
            def _fk_on(dbapi_conn, _):  # enforce FK cascades on SQLite
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA foreign_keys=ON")
                cur.close()

        self.session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    # Arbitrary constant identifying the GSaralCloud bootstrap advisory lock.
    BOOTSTRAP_LOCK_ID = 727011

    def create_all(self) -> None:
        IamBase.metadata.create_all(bind=self.engine)
        logger.info("IAM/FinOps/Ingestion tables ensured")

    def bootstrap(self, after_create: Optional[Callable[[], None]] = None) -> None:
        """Create tables (and run e.g. the seeder) exactly once across concurrent starters.

        Several uvicorn workers — and several Kubernetes pods — start at the same moment. Parallel
        CREATE TABLE on PostgreSQL fails with a duplicate pg_type error, which crashed workers.
        PostgreSQL: a session-level advisory lock serialises bootstrap across processes AND pods.
        SQLite: a file lock (single host).
        """
        if self.engine.dialect.name == "postgresql":
            with self.engine.connect() as conn:
                conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": self.BOOTSTRAP_LOCK_ID})
                try:
                    IamBase.metadata.create_all(bind=conn)
                    conn.commit()
                    if after_create:
                        after_create()
                finally:
                    conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": self.BOOTSTRAP_LOCK_ID})
                    conn.commit()
        else:
            with open("/tmp/gsaral_iam_bootstrap.lock", "w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                try:
                    self.create_all()
                    if after_create:
                        after_create()
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)
        logger.info("IAM/FinOps/Ingestion tables ensured")

    @contextmanager
    def session(self) -> Generator[Session, None, None]:
        s = self.session_factory()
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()

    def dispose(self) -> None:
        self.engine.dispose()


_store: Optional[IAMStore] = None


def get_store() -> IAMStore:
    if _store is None:
        raise RuntimeError("IAM store not initialised; call init_store() at startup")
    return _store


def init_store(url: str, after_create: Optional[Callable[[], None]] = None) -> IAMStore:
    global _store
    _store = IAMStore(url)
    _store.bootstrap(after_create)
    return _store


def set_store(store: Optional[IAMStore]) -> None:
    global _store
    _store = store
