"""Source-link helpers shared by RAG, agentic RAG, LLM clients and Telegram.

The base project assumed every chunk was an arXiv paper and built https://arxiv.org/pdf/<id>.pdf links.
Client documents (doc_id like ``gold-dfa4ea0e0545a7b7``) must instead be shown as internal references.
"""

from __future__ import annotations

import re
from typing import Optional

_ARXIV_NEW = re.compile(r"^\d{4}\.\d{4,5}(v\d+)?$")
_ARXIV_OLD = re.compile(r"^[a-z\-]+(\.[A-Z]{2})?/\d{7}(v\d+)?$")


def is_arxiv_id(identifier: Optional[str]) -> bool:
    return bool(identifier) and bool(_ARXIV_NEW.match(identifier) or _ARXIV_OLD.match(identifier))


def source_link(identifier: Optional[str], *, tier: Optional[str] = None, file_name: Optional[str] = None,
                kind: str = "pdf") -> str:
    """https://arxiv.org/... for genuine arXiv IDs, otherwise doc://<TIER>/<file name or doc id>."""
    identifier = identifier or ""
    if is_arxiv_id(identifier):
        clean = re.sub(r"v\d+$", "", identifier)
        return f"https://arxiv.org/{'pdf' if kind == 'pdf' else 'abs'}/{clean}" + (".pdf" if kind == "pdf" else "")
    if not tier and "-" in identifier:
        tier = identifier.split("-", 1)[0].upper()
    return f"doc://{tier or 'DOC'}/{file_name or identifier}"
