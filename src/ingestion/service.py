"""Subscription-aware ingestion pipeline: validate → parse → chunk → embed → index (hybrid-ready).

Every document MUST be assigned to exactly one subscription (GOLD / SILVER / BRONZE / custom).
There is deliberately no default: the uploader is asked "Is this data for Golden, Silver or Bronze?"
(Admin UI), the API rejects requests without it, and the drop-folder layout encodes it in the path:

    <INGESTION__DROP_ROOT>/GOLD/annual_report.pdf
    <INGESTION__DROP_ROOT>/GOLD/annual_report.pdf.meta.json   (optional sidecar)
    <INGESTION__DROP_ROOT>/SILVER/products.csv

Sidecar format (all optional):
    {"title": "...", "classification": "confidential", "acl": ["group:GoldenUser"],
     "department": "Wealth", "tags": ["policy", "2026"]}
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import select
from src.finops.meter import load_pricing, start_meter, stop_meter
from src.iam.models import IngestionJob, Subscription
from src.iam.principal import CLASSIFICATION_LEVELS
from src.iam.store import get_store
from src.ingestion.parsers import IngestionValidationError, parse, validate

logger = logging.getLogger(__name__)

ACL_PATTERN_PREFIXES = ("public", "group:", "user:")


def normalise_classification(value) -> int:
    if value is None or value == "":
        return CLASSIFICATION_LEVELS["internal"]
    if isinstance(value, int) or str(value).isdigit():
        level = int(value)
        if 0 <= level <= 3:
            return level
    level = CLASSIFICATION_LEVELS.get(str(value).lower())
    if level is None:
        raise IngestionValidationError("classification must be one of public|internal|confidential|restricted")
    return level


def normalise_acl(acl: Optional[list[str]]) -> list[str]:
    values = [a.strip() for a in (acl or []) if a and a.strip()]
    if not values:
        return ["public"]  # 'public' = everyone who can see this subscription's data
    for a in values:
        if not (a == "public" or a.startswith(("group:", "user:"))):
            raise IngestionValidationError(f"Invalid ACL entry '{a}' (use public, group:<Name> or user:<CODE>)")
    return sorted(set(values))


class IngestionService:
    def __init__(self, settings, opensearch_client, embeddings_client, chunker):
        self.settings = settings
        self.opensearch = opensearch_client
        self.embeddings = embeddings_client
        self.chunker = chunker
        self.allowed_ext = [e.strip().lower() for e in settings.ingestion.allowed_extensions.split(",") if e.strip()]

    # ── Helpers ─────────────────────────────────────────────────────────────
    def active_subscription_codes(self) -> list[str]:
        with get_store().session() as s:
            return [c for (c,) in s.execute(select(Subscription.code).where(Subscription.is_active.is_(True))).all()]

    def _require_subscription(self, code: str) -> str:
        code = (code or "").strip().upper()
        if not code:
            raise IngestionValidationError("subscription is required: is this data for GOLD, SILVER or BRONZE?")
        if code not in self.active_subscription_codes():
            raise IngestionValidationError(f"Unknown or inactive subscription '{code}'")
        return code

    # ── Core pipeline ───────────────────────────────────────────────────────
    def register_job(
        self,
        *,
        content: bytes,
        filename: str,
        subscription: str,
        classification=None,
        acl: Optional[list[str]] = None,
        department: Optional[str] = None,
        tags: Optional[list[str]] = None,
        title: Optional[str] = None,
        source_type: str = "upload",
        source_uri: str = "",
        uploaded_by: Optional[str] = None,
        replace: bool = False,
    ) -> dict:
        """Validate and create (or dedupe) an ingestion job. Cheap; heavy work happens in process_job."""
        subscription = self._require_subscription(subscription)
        safe_name = validate(content, filename, self.allowed_ext, self.settings.ingestion.max_file_mb)
        level = normalise_classification(classification)
        acl_values = normalise_acl(acl)
        sha = hashlib.sha256(content).hexdigest()

        with get_store().session() as s:
            existing = s.scalars(
                select(IngestionJob).where(IngestionJob.subscription_code == subscription, IngestionJob.sha256 == sha)
            ).first()
            if existing and existing.status in ("indexed", "processing", "pending") and not replace:
                return {"job_id": existing.id, "doc_id": existing.doc_id, "status": existing.status, "duplicate": True}
            if existing:
                job = existing
                job.status, job.error = "pending", None
            else:
                job = IngestionJob(doc_id=f"{subscription.lower()}-{sha[:16]}", subscription_code=subscription, sha256=sha)
                s.add(job)
            job.filename = safe_name
            job.title = (title or "")[:500]
            job.size_bytes = len(content)
            job.source_type = source_type
            job.source_uri = source_uri[:1000]
            job.classification = level
            job.acl = acl_values
            job.department = department
            job.tags = list(tags or [])
            job.uploaded_by = uploaded_by
            s.flush()
            return {"job_id": job.id, "doc_id": job.doc_id, "status": job.status, "duplicate": False}

    async def process_job(self, job_id: str, content: bytes) -> dict:
        """Parse → chunk → embed → index. Records embedding cost on the job and in the FinOps ledger."""
        with get_store().session() as s:
            job = s.get(IngestionJob, job_id)
            if job is None:
                raise ValueError("job not found")
            job.status = "processing"
            snapshot = {c.name: getattr(job, c.name) for c in IngestionJob.__table__.columns}

        meter, token = start_meter("ingest")
        try:
            parsed = parse(content, snapshot["filename"])
            if not parsed.text.strip():
                raise IngestionValidationError("No extractable text (scanned PDF? enable OCR via Docling)")
            title = snapshot["title"] or parsed.title or snapshot["filename"]
            chunks = self.chunker.chunk_text(parsed.text, arxiv_id=snapshot["doc_id"], paper_id=snapshot["id"])
            if not chunks:
                raise IngestionValidationError("Document produced no chunks")

            # Re-ingest: remove previous chunks of this document in this subscription only.
            try:
                self.opensearch.delete_document(snapshot["doc_id"], snapshot["subscription_code"])
            except Exception as e:
                logger.debug(f"Pre-delete skipped: {e}")

            vectors = await self.embeddings.embed_passages(texts=[c.text for c in chunks], batch_size=50)
            if len(vectors) != len(chunks):
                raise RuntimeError("Embedding count mismatch")

            now = datetime.now(timezone.utc).isoformat()
            docs = []
            for chunk, vector in zip(chunks, vectors, strict=True):
                docs.append(
                    {
                        "chunk_data": {
                            "doc_id": snapshot["doc_id"],
                            # legacy fields kept so existing prompts/UI keep working
                            "arxiv_id": snapshot["doc_id"],
                            "paper_id": snapshot["id"],
                            "title": title,
                            "abstract": "",
                            "authors": snapshot["uploaded_by"] or "",
                            "categories": list(snapshot["tags"] or []),
                            "chunk_index": chunk.metadata.chunk_index,
                            "chunk_text": chunk.text,
                            "chunk_word_count": chunk.metadata.word_count,
                            "start_char": chunk.metadata.start_char,
                            "end_char": chunk.metadata.end_char,
                            "section_title": chunk.metadata.section_title,
                            "embedding_model": self.settings.ingestion.embedding_model_name,
                            "created_at": now,
                            "updated_at": now,
                            # access control
                            "subscription_tier": snapshot["subscription_code"],
                            "acl": list(snapshot["acl"] or ["public"]),
                            "classification_level": int(snapshot["classification"]),
                            "department": snapshot["department"] or None,
                            "source_type": snapshot["source_type"],
                            "source_uri": snapshot["source_uri"],
                            "file_name": snapshot["filename"],
                            "tags": list(snapshot["tags"] or []),
                            "uploaded_by": snapshot["uploaded_by"],
                            "ingestion_job_id": snapshot["id"],
                        },
                        "embedding": vector,
                    }
                )
            # drop None-valued keys (strict mapping accepts missing fields, not explicit nulls for keywords)
            for d in docs:
                d["chunk_data"] = {k: v for k, v in d["chunk_data"].items() if v is not None}
            result = self.opensearch.bulk_index_chunks(docs)
            cost = meter.cost_usd(load_pricing(self.settings.finops.pricing_file))
            with get_store().session() as s:
                job = s.get(IngestionJob, job_id)
                job.status = "indexed" if result.get("failed", 0) == 0 else "failed"
                job.chunks_indexed = int(result.get("success", 0))
                job.embedding_tokens = meter.embedding_tokens
                job.cost_usd = cost
                job.title = title[:500]
                job.error = None if job.status == "indexed" else f"{result.get('failed')} chunks failed"
            logger.info(f"Ingested {snapshot['filename']} into {snapshot['subscription_code']}: {len(chunks)} chunks")
            return {"job_id": job_id, "status": "indexed", "chunks": len(chunks), "cost_usd": cost}
        except Exception as e:
            logger.error(f"Ingestion failed for job {job_id}: {e}")
            with get_store().session() as s:
                job = s.get(IngestionJob, job_id)
                if job:
                    job.status = "failed"
                    job.error = str(e)[:2000]
            return {"job_id": job_id, "status": "failed", "error": str(e)}
        finally:
            stop_meter(token)
            self._ledger(meter, snapshot)

    def _ledger(self, meter, snapshot: dict) -> None:
        from src.iam.models import UsageRecord

        try:
            cost = meter.cost_usd(load_pricing(self.settings.finops.pricing_file))
            with get_store().session() as s:
                s.add(
                    UsageRecord(
                        request_id=f"ingest-{snapshot['id']}",
                        user_code=snapshot["uploaded_by"],
                        subscription_code=snapshot["subscription_code"],
                        endpoint="ingest",
                        model=self.settings.ingestion.embedding_model_name,
                        embedding_tokens=meter.embedding_tokens,
                        cost_usd=cost,
                    )
                )
        except Exception as e:
            logger.error(f"Ingestion ledger write failed: {e}")

    # ── Pre-defined drop location ───────────────────────────────────────────
    def scan_drop_folder(self, subscriptions: list[str]) -> list[dict]:
        """List candidate files under <drop_root>/<SUB>/ for the given subscriptions."""
        root = Path(self.settings.ingestion.drop_root).resolve()
        found = []
        for code in subscriptions:
            folder = (root / code).resolve()
            if not str(folder).startswith(str(root)) or not folder.is_dir():
                continue
            for path in sorted(folder.rglob("*")):
                if not path.is_file() or path.name.endswith(".meta.json") or path.name.startswith("."):
                    continue
                if path.is_symlink() or not str(path.resolve()).startswith(str(folder)):
                    continue  # never follow links out of the drop zone
                if path.suffix.lower() not in self.allowed_ext:
                    continue
                meta_path = path.with_name(path.name + ".meta.json")
                meta = {}
                if meta_path.exists():
                    try:
                        meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    except Exception as e:
                        logger.warning(f"Bad sidecar {meta_path.name}: {e}")
                found.append({"subscription": code, "path": path, "meta": meta})
        return found

    def list_s3_objects(self, subscriptions: list[str]) -> list[dict]:
        bucket = self.settings.ingestion.s3_bucket
        if not bucket:
            return []
        import boto3

        s3 = boto3.client("s3")
        out = []
        for code in subscriptions:
            prefix = f"{self.settings.ingestion.s3_prefix.strip('/')}/{code}/"
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
                for obj in page.get("Contents", []):
                    key = obj["Key"]
                    if key.endswith("/") or key.endswith(".meta.json"):
                        continue
                    if Path(key).suffix.lower() in self.allowed_ext:
                        out.append({"subscription": code, "bucket": bucket, "key": key})
        return out

    @staticmethod
    def new_id() -> str:
        return str(uuid.uuid4())
