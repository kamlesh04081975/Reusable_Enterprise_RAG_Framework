"""Subscription-wise data ingestion API.

The very first question for every upload is "Is this data for Golden, Silver or Bronze?" —
``subscription`` is a required form field with no default, and the caller must hold
``ingest:upload`` *in that subscription* (GoldenAdmin → GOLD only; MainAdmin → any).
"""

from __future__ import annotations

import logging
from typing import Optional

import anyio
from fastapi import APIRouter, BackgroundTasks, File, Form, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from src.iam.deps import PrincipalDep, authorize
from src.iam.models import IngestionJob, Subscription
from src.iam.permissions import Permission
from src.iam.principal import CLASSIFICATION_NAMES
from src.iam.service import write_audit
from src.iam.store import get_store
from src.ingestion.parsers import IngestionValidationError
from src.ingestion.service import normalise_classification

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/ingest", tags=["ingestion"])


def _svc(request: Request):
    svc = getattr(request.app.state, "ingestion_service", None)
    if svc is None:
        raise HTTPException(503, "Ingestion service unavailable")
    return svc


def _split(value: Optional[str]) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def _authorize_upload(principal, request: Request, subscription: str, classification, department: Optional[str]) -> int:
    level = normalise_classification(classification)
    authorize(
        principal, Permission.INGEST_UPLOAD, subscription=subscription, request=request,
        resource={"classification": level, "department": department},
    )
    sub = principal.subscriptions.get(subscription)
    if sub and level > sub.max_classification:
        raise HTTPException(
            422,
            f"{subscription} subscription only holds data up to '{CLASSIFICATION_NAMES[sub.max_classification]}'; "
            f"got '{CLASSIFICATION_NAMES[level]}'",
        )
    return level


def _validate_acl_groups(acl: list[str]) -> None:
    from src.iam.models import Group, User

    groups = [a[6:] for a in acl if a.startswith("group:")]
    users = [a[5:] for a in acl if a.startswith("user:")]
    with get_store().session() as s:
        if groups:
            found = {n for (n,) in s.execute(select(Group.name).where(Group.name.in_(groups))).all()}
            missing = set(groups) - found
            if missing:
                raise HTTPException(422, f"Unknown group(s) in ACL: {sorted(missing)}")
        if users:
            found = {c for (c,) in s.execute(select(User.user_code).where(User.user_code.in_(users))).all()}
            missing = set(users) - found
            if missing:
                raise HTTPException(422, f"Unknown user(s) in ACL: {sorted(missing)}")


@router.get("/subscriptions")
async def upload_targets(principal: PrincipalDep) -> dict:
    """Subscriptions this caller may upload into — drives the 'Golden, Silver or Bronze?' prompt."""
    codes = principal.subscriptions_with(Permission.INGEST_UPLOAD)
    with get_store().session() as s:
        subs = s.scalars(select(Subscription).where(Subscription.code.in_(codes)).order_by(Subscription.rank.desc())).all()
        return {
            "question": "Is this data for " + ", ".join(x.name for x in subs[:-1]) + (" or " if len(subs) > 1 else "") + (subs[-1].name if subs else "") + "?",
            "subscriptions": [
                {"code": x.code, "name": x.name, "max_classification": CLASSIFICATION_NAMES[x.max_classification]}
                for x in subs
            ],
            "classifications": list(CLASSIFICATION_NAMES.values()),
        }


@router.post("/upload", status_code=202)
async def upload(
    request: Request,
    principal: PrincipalDep,
    background: BackgroundTasks,
    files: list[UploadFile] = File(..., description="One or more files"),
    subscription: str = Form(..., description="REQUIRED: GOLD, SILVER, BRONZE (or a custom code)"),
    classification: str = Form("internal", description="public|internal|confidential|restricted"),
    acl: str = Form("", description="Comma list: public, group:GoldenUser, user:G002 (empty = public within tier)"),
    department: Optional[str] = Form(None, max_length=100),
    tags: str = Form(""),
    title: Optional[str] = Form(None, max_length=500),
    replace: bool = Form(False),
) -> dict:
    subscription = subscription.strip().upper()
    if not subscription:
        raise HTTPException(422, "Please choose the subscription: is this data for Golden, Silver or Bronze?")
    try:
        _authorize_upload(principal, request, subscription, classification, department)
    except IngestionValidationError as e:
        raise HTTPException(422, str(e))
    acl_list = _split(acl)
    _validate_acl_groups(acl_list)
    svc = _svc(request)
    max_bytes = request.app.state.settings.ingestion.max_file_mb * 1024 * 1024
    results = []
    for f in files[:20]:
        content = await f.read(max_bytes + 1)
        try:
            job = await anyio.to_thread.run_sync(
                lambda data=content, name=(f.filename or "upload"): svc.register_job(
                    content=data, filename=name, subscription=subscription,
                    classification=classification, acl=acl_list, department=department, tags=_split(tags),
                    title=title if len(files) == 1 else None, source_type="upload", source_uri=f"upload://{name}",
                    uploaded_by=principal.user_code, replace=replace,
                )
            )
        except IngestionValidationError as e:
            results.append({"file": f.filename, "status": "rejected", "error": str(e)})
            continue
        if not job["duplicate"]:
            background.add_task(svc.process_job, job["job_id"], content)
        results.append({"file": f.filename, **job})
    write_audit(action="ingest.upload", decision="allow", principal=principal, subscription_code=subscription,
                resource=",".join((f.filename or "")[:40] for f in files[:20]),
                request_id=getattr(request.state, "request_id", ""), details={"results": results})
    return {"subscription": subscription, "results": results}


class SyncRequest(BaseModel):
    subscription: str = Field(..., description="GOLD / SILVER / BRONZE")
    source: str = Field("drop_folder", pattern="^(drop_folder|s3)$")


@router.post("/sync", status_code=202)
async def sync_source(body: SyncRequest, request: Request, principal: PrincipalDep, background: BackgroundTasks) -> dict:
    """Pull files from the pre-defined location for one subscription (<drop_root>/<SUB>/ or s3://…/<SUB>/)."""
    code = body.subscription.strip().upper()
    authorize(principal, Permission.INGEST_UPLOAD, subscription=code, request=request)
    svc = _svc(request)
    queued, skipped, rejected = [], [], []

    if body.source == "drop_folder":
        items = await anyio.to_thread.run_sync(svc.scan_drop_folder, [code])
        for item in items:
            meta = item["meta"] or {}
            try:
                level = normalise_classification(meta.get("classification"))
                sub = principal.subscriptions.get(code)
                if sub and level > sub.max_classification:
                    raise IngestionValidationError("classification above subscription ceiling")
                content = item["path"].read_bytes()
                job = svc.register_job(
                    content=content, filename=item["path"].name, subscription=code,
                    classification=meta.get("classification"), acl=meta.get("acl"), department=meta.get("department"),
                    tags=meta.get("tags"), title=meta.get("title"), source_type="drop_folder",
                    source_uri=str(item["path"]), uploaded_by=principal.user_code,
                )
            except (IngestionValidationError, OSError) as e:
                rejected.append({"file": item["path"].name, "error": str(e)})
                continue
            if job["duplicate"]:
                skipped.append(item["path"].name)
            else:
                background.add_task(svc.process_job, job["job_id"], content)
                queued.append(item["path"].name)
    else:
        import boto3

        s3 = boto3.client("s3")
        for obj in await anyio.to_thread.run_sync(svc.list_s3_objects, [code]):
            try:
                content = s3.get_object(Bucket=obj["bucket"], Key=obj["key"])["Body"].read()
                meta = {}
                try:
                    import json

                    meta = json.loads(s3.get_object(Bucket=obj["bucket"], Key=obj["key"] + ".meta.json")["Body"].read())
                except Exception:
                    pass
                job = svc.register_job(
                    content=content, filename=obj["key"].rsplit("/", 1)[-1], subscription=code,
                    classification=meta.get("classification"), acl=meta.get("acl"), department=meta.get("department"),
                    tags=meta.get("tags"), title=meta.get("title"), source_type="s3",
                    source_uri=f"s3://{obj['bucket']}/{obj['key']}", uploaded_by=principal.user_code,
                )
            except Exception as e:
                rejected.append({"file": obj["key"], "error": str(e)})
                continue
            if job["duplicate"]:
                skipped.append(obj["key"])
            else:
                background.add_task(svc.process_job, job["job_id"], content)
                queued.append(obj["key"])

    write_audit(action="ingest.sync", decision="allow", principal=principal, subscription_code=code,
                resource=body.source, request_id=getattr(request.state, "request_id", ""),
                details={"queued": len(queued), "skipped": len(skipped), "rejected": len(rejected)})
    return {"subscription": code, "source": body.source, "queued": queued, "skipped_duplicates": skipped, "rejected": rejected}


@router.get("/jobs")
async def list_jobs(principal: PrincipalDep, subscription: Optional[str] = None, limit: int = Query(100, ge=1, le=500)) -> list[dict]:
    readable = set(principal.subscriptions_with(Permission.INGEST_READ))
    if not readable:
        raise HTTPException(403, "No ingestion scope")
    with get_store().session() as s:
        stmt = select(IngestionJob).where(IngestionJob.subscription_code.in_(readable)).order_by(IngestionJob.created_at.desc()).limit(limit)
        if subscription:
            stmt = stmt.where(IngestionJob.subscription_code == subscription.upper())
        return [
            {"job_id": j.id, "doc_id": j.doc_id, "subscription": j.subscription_code, "file": j.filename, "title": j.title,
             "status": j.status, "chunks": j.chunks_indexed, "classification": CLASSIFICATION_NAMES.get(j.classification),
             "acl": j.acl, "department": j.department, "source": j.source_type, "size_bytes": j.size_bytes,
             "embedding_tokens": j.embedding_tokens, "cost_usd": j.cost_usd, "error": j.error, "uploaded_by": j.uploaded_by,
             "created_at": j.created_at.isoformat() if j.created_at else None}
            for j in s.scalars(stmt).all()
        ]


@router.delete("/documents/{doc_id}")
async def delete_document(doc_id: str, request: Request, principal: PrincipalDep, subscription: str = Query(...)) -> dict:
    code = subscription.upper()
    authorize(principal, Permission.INGEST_DELETE, subscription=code, request=request, audit_allow=True)
    with get_store().session() as s:
        jobs = s.scalars(select(IngestionJob).where(IngestionJob.doc_id == doc_id, IngestionJob.subscription_code == code)).all()
        if not jobs:
            raise HTTPException(404, "Document not found in this subscription")
        deleted = request.app.state.opensearch_client.delete_document(doc_id, code)
        for j in jobs:
            j.status = "deleted"
            j.chunks_indexed = 0
    return {"doc_id": doc_id, "subscription": code, "chunks_deleted": deleted}
