"""IAM data model for GSaralCloud RAG Framework.

Hierarchy (matches the requirement document):

    MainAdmin (group, platform scope)
      ├── GoldenAdmin  (group, subscription=GOLD,   admin)  ── roles: goldenRole, goldenAdminRole
      ├── SilverAdmin  (group, subscription=SILVER, admin)  ── roles: silverRole, silverAdminRole
      └── BronzeAdmin  (group, subscription=BRONZE, admin)  ── roles: bronzeRole, bronzeAdminRole
    GoldenUser / SilverUser / BronzeUser (groups, members G00x / S00x / B00x)

* A Subscription is a data + entitlement boundary (data is stamped with its code at ingestion).
* A Group belongs to at most one Subscription (NULL = platform scope, e.g. MainAdmin).
* A Role is a named bundle of permissions; roles are attached to groups (never directly to users),
  which keeps assignments auditable.
* Users carry free-form ``attributes`` (department, clearance, region, ...) used by ABAC.

Tables live on their own declarative base so the IAM store can run on PostgreSQL in production and
SQLite in tests / quick local demos.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Table, Text, UniqueConstraint
from sqlalchemy.orm import declarative_base, relationship

IamBase = declarative_base()


def _uuid() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


user_groups = Table(
    "iam_user_groups",
    IamBase.metadata,
    Column("user_id", String(36), ForeignKey("iam_users.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", String(36), ForeignKey("iam_groups.id", ondelete="CASCADE"), primary_key=True),
)

group_roles = Table(
    "iam_group_roles",
    IamBase.metadata,
    Column("group_id", String(36), ForeignKey("iam_groups.id", ondelete="CASCADE"), primary_key=True),
    Column("role_id", String(36), ForeignKey("iam_roles.id", ondelete="CASCADE"), primary_key=True),
)


class Subscription(IamBase):
    __tablename__ = "iam_subscriptions"

    id = Column(String(36), primary_key=True, default=_uuid)
    code = Column(String(32), unique=True, nullable=False, index=True)  # GOLD / SILVER / BRONZE / <custom>
    name = Column(String(100), nullable=False)
    description = Column(Text, default="")
    # Higher rank = higher tier. Used for "inherits_lower_tiers" data visibility.
    rank = Column(Integer, nullable=False, default=0)
    inherits_lower_tiers = Column(Boolean, nullable=False, default=True)
    is_active = Column(Boolean, nullable=False, default=True)

    # FinOps / entitlement knobs
    monthly_budget_usd = Column(Float, nullable=False, default=0.0)  # 0 = unlimited
    monthly_token_quota = Column(Integer, nullable=False, default=0)  # 0 = unlimited
    per_user_monthly_budget_usd = Column(Float, nullable=False, default=0.0)  # 0 = unlimited
    default_model = Column(String(120), default="gpt-4o-mini")
    allowed_models = Column(JSON, default=list)  # [] = any model
    max_top_k = Column(Integer, default=10)
    rate_limit_per_minute = Column(Integer, default=60)
    features = Column(JSON, default=dict)  # e.g. {"agentic": true, "web_search": false, "hitl": true}
    max_classification = Column(Integer, default=3)  # highest data classification this tier may ever see

    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    groups = relationship("Group", back_populates="subscription")


class Role(IamBase):
    __tablename__ = "iam_roles"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, default="")
    permissions = Column(JSON, nullable=False, default=list)  # list[str] of Permission values
    is_system = Column(Boolean, default=False)  # seeded roles cannot be deleted from the UI
    created_at = Column(DateTime(timezone=True), default=utcnow)

    groups = relationship("Group", secondary=group_roles, back_populates="roles")


class Group(IamBase):
    __tablename__ = "iam_groups"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, default="")
    subscription_id = Column(String(36), ForeignKey("iam_subscriptions.id"), nullable=True)
    parent_group_id = Column(String(36), ForeignKey("iam_groups.id"), nullable=True)
    is_admin_group = Column(Boolean, default=False)
    # Maps an IdP group name (OIDC "groups" claim) onto this local group for SSO users.
    external_group_name = Column(String(200), nullable=True, index=True)
    is_system = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    subscription = relationship("Subscription", back_populates="groups")
    parent = relationship("Group", remote_side=[id])
    roles = relationship("Role", secondary=group_roles, back_populates="groups")
    users = relationship("User", secondary=user_groups, back_populates="groups")


class User(IamBase):
    __tablename__ = "iam_users"

    id = Column(String(36), primary_key=True, default=_uuid)
    user_code = Column(String(32), unique=True, nullable=False, index=True)  # G001, S002, M001 ...
    email = Column(String(255), unique=True, nullable=True, index=True)
    display_name = Column(String(200), default="")
    # local | oidc. A dummy local user becomes a real one by setting email (+ optional
    # external_subject) and auth_provider=oidc; first SSO login then links by email.
    auth_provider = Column(String(20), nullable=False, default="local")
    external_subject = Column(String(255), nullable=True, index=True)
    password_hash = Column(String(255), nullable=True)
    must_change_password = Column(Boolean, default=True)
    is_active = Column(Boolean, nullable=False, default=True)
    is_main_admin = Column(Boolean, nullable=False, default=False)
    is_dummy = Column(Boolean, nullable=False, default=False)
    attributes = Column(JSON, default=dict)  # ABAC subject attributes: department, clearance, region, ...
    monthly_budget_usd = Column(Float, nullable=True)  # per-user override, NULL = use subscription default
    failed_logins = Column(Integer, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    token_version = Column(Integer, nullable=False, default=0)  # bump to revoke all tokens
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    groups = relationship("Group", secondary=user_groups, back_populates="users")


class ApiKey(IamBase):
    """Service / automation credentials. Only the SHA-256 hash is stored."""

    __tablename__ = "iam_api_keys"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(100), nullable=False)
    key_hash = Column(String(64), unique=True, nullable=False, index=True)
    display = Column(String(40), nullable=False)
    user_id = Column(String(36), ForeignKey("iam_users.id", ondelete="CASCADE"), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    revoked = Column(Boolean, default=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    user = relationship("User")


class RefreshToken(IamBase):
    __tablename__ = "iam_refresh_tokens"

    id = Column(String(36), primary_key=True, default=_uuid)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(String(36), ForeignKey("iam_users.id", ondelete="CASCADE"), nullable=False)
    family_id = Column(String(36), nullable=False, index=True)  # rotation family for reuse detection
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AuditLog(IamBase):
    """Append-only security & admin audit trail (who did what, when, allowed or denied)."""

    __tablename__ = "iam_audit_log"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(DateTime(timezone=True), default=utcnow, index=True)
    request_id = Column(String(64), index=True)
    user_id = Column(String(36), index=True, nullable=True)
    user_code = Column(String(32), index=True, nullable=True)
    subscription_code = Column(String(32), index=True, nullable=True)
    action = Column(String(100), index=True, nullable=False)
    resource = Column(String(255), default="")
    decision = Column(String(10), nullable=False)  # allow | deny | info
    reason = Column(Text, default="")
    ip = Column(String(64), default="")
    user_agent = Column(String(255), default="")
    details = Column(JSON, default=dict)


class UsageRecord(IamBase):
    """FinOps ledger: one row per billable request."""

    __tablename__ = "finops_usage"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(DateTime(timezone=True), default=utcnow, index=True)
    request_id = Column(String(64), index=True)
    user_id = Column(String(36), index=True, nullable=True)
    user_code = Column(String(32), index=True, nullable=True)
    subscription_code = Column(String(32), index=True, nullable=True)
    endpoint = Column(String(100), index=True)
    model = Column(String(120), default="")
    prompt_tokens = Column(Integer, default=0)
    completion_tokens = Column(Integer, default=0)
    embedding_tokens = Column(Integer, default=0)
    llm_calls = Column(Integer, default=0)
    cache_hit = Column(Boolean, default=False)
    latency_ms = Column(Integer, default=0)
    cost_usd = Column(Float, default=0.0)
    status = Column(String(20), default="ok")
    query_fingerprint = Column(String(32), index=True, default="")  # hash only, never raw text
    trace_id = Column(String(64), nullable=True)


class IngestionJob(IamBase):
    __tablename__ = "ingestion_jobs"
    __table_args__ = (UniqueConstraint("subscription_code", "sha256", name="uq_ingest_sub_sha"),)

    id = Column(String(36), primary_key=True, default=_uuid)
    doc_id = Column(String(64), index=True, nullable=False)
    subscription_code = Column(String(32), index=True, nullable=False)
    filename = Column(String(255), nullable=False)
    title = Column(String(500), default="")
    sha256 = Column(String(64), nullable=False)
    size_bytes = Column(Integer, default=0)
    source_type = Column(String(20), default="upload")  # upload | drop_folder | s3
    source_uri = Column(String(1000), default="")
    classification = Column(Integer, default=1)
    department = Column(String(100), nullable=True)
    acl = Column(JSON, default=list)
    tags = Column(JSON, default=list)
    status = Column(String(20), default="pending")  # pending | processing | indexed | failed | deleted
    chunks_indexed = Column(Integer, default=0)
    embedding_tokens = Column(Integer, default=0)
    cost_usd = Column(Float, default=0.0)
    error = Column(Text, nullable=True)
    uploaded_by = Column(String(32), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
