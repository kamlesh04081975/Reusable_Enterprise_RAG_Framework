"""Shared test configuration.

* Points the IAM store at in-memory SQLite and seeds the dummy GOLD/SILVER/BRONZE organisation.
* Stubs Docling (a heavy optional dependency of the legacy arXiv PDF pipeline) when not installed.
"""
import os
import sys
import types

# ── Environment for Settings (must be set before src.config is imported) ──────
os.environ.update(
    {
        "ENVIRONMENT": "development",
        "IAM__DATABASE_URL": "sqlite://",
        "IAM__SEED_DEFAULT_PASSWORD": "Seed@Password123",
        "IAM__SEED_FILE": "config/iam/seed.yaml",
        "IAM__ABAC_POLICY_FILE": "config/iam/abac_policies.yaml",
        "FINOPS__PRICING_FILE": "config/finops/pricing.yaml",
        "LANGFUSE__ENABLED": "false",
        "LOGFIRE__ENABLED": "false",
        "MCP__ENABLED": "false",
        "SECURITY__RATE_LIMIT_ENABLED": "true",
        "OPENAI_MODEL": "gpt-4o-mini",
    }
)

# Docling is a heavy optional dependency of the legacy PDF pipeline; stub it for unit tests only.
try:  # pragma: no cover
    import docling  # noqa: F401
except ImportError:  # pragma: no cover
    for name in ("docling", "docling.datamodel", "docling.datamodel.base_models", "docling.datamodel.pipeline_options", "docling.document_converter"):
        mod = types.ModuleType(name)
        sys.modules[name] = mod
    class _Stub:
        def __init__(self, *a, **k):
            pass

    sys.modules["docling.datamodel.base_models"].InputFormat = type("InputFormat", (), {"PDF": "pdf"})
    sys.modules["docling.datamodel.pipeline_options"].PdfPipelineOptions = _Stub
    sys.modules["docling.document_converter"].DocumentConverter = _Stub
    sys.modules["docling.document_converter"].PdfFormatOption = _Stub
    # Docling-specific tests need the real library (installed in the Docker image).
    collect_ignore = ["unit/services/test_pdf_parser.py"]

