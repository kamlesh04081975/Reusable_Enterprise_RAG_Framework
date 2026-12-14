"""Safe file validation + text extraction for client data.

Validation (OWASP A04/A08 – file upload):
  * extension allow-list, size limit, sanitised file names (no path traversal)
  * magic-byte / structure check: the content must actually be what the extension claims
  * DOCX zip-bomb guard (total uncompressed size + entry count)
  * text formats must be valid UTF-8 with no NUL bytes
"""

from __future__ import annotations

import csv
import io
import json
import re
import unicodedata
import zipfile
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import PurePath


class IngestionValidationError(ValueError):
    pass


@dataclass
class ParsedDocument:
    text: str
    title: str
    pages: int = 0


def sanitize_filename(name: str) -> str:
    base = PurePath((name or "").replace("\\", "/")).name
    base = unicodedata.normalize("NFKC", base)
    base = re.sub(r"[^\w.\- ]", "_", base).strip(" .")
    return base[:200] or "document"


def validate(content: bytes, filename: str, allowed_extensions: list[str], max_mb: int) -> str:
    safe = sanitize_filename(filename)
    ext = PurePath(safe).suffix.lower()
    if ext not in allowed_extensions:
        raise IngestionValidationError(f"File type '{ext}' not allowed. Allowed: {', '.join(allowed_extensions)}")
    if not content:
        raise IngestionValidationError("File is empty")
    if len(content) > max_mb * 1024 * 1024:
        raise IngestionValidationError(f"File exceeds {max_mb} MB limit")

    if ext == ".pdf":
        if not content[:1024].lstrip().startswith(b"%PDF-"):
            raise IngestionValidationError("Content is not a valid PDF")
    elif ext == ".docx":
        if not content.startswith(b"PK\x03\x04"):
            raise IngestionValidationError("Content is not a valid DOCX")
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as z:
                infos = z.infolist()
                if len(infos) > 2000 or sum(i.file_size for i in infos) > 200 * 1024 * 1024:
                    raise IngestionValidationError("DOCX archive too large when decompressed")
                if "word/document.xml" not in z.namelist():
                    raise IngestionValidationError("DOCX is missing word/document.xml")
        except zipfile.BadZipFile:
            raise IngestionValidationError("Corrupt DOCX archive")
    else:
        if b"\x00" in content:
            raise IngestionValidationError("Binary content not allowed for text formats")
        try:
            content.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise IngestionValidationError("Text files must be UTF-8 encoded")
    return safe


class _TextHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts: list[str] = []
        self.title = ""
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript"):
            self._skip += 1
        if tag == "title":
            self._in_title = True
        if tag in ("p", "br", "div", "li", "h1", "h2", "h3", "tr"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._skip:
            return
        if self._in_title:
            self.title += data
        self.parts.append(data)


def _flatten_json(obj, prefix="") -> list[str]:
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            lines += _flatten_json(v, f"{prefix}{k}.")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            lines += _flatten_json(v, f"{prefix}{i}.")
    else:
        lines.append(f"{prefix.rstrip('.')}: {obj}")
    return lines


def parse(content: bytes, filename: str) -> ParsedDocument:
    ext = PurePath(filename).suffix.lower()
    stem = PurePath(filename).stem.replace("_", " ")

    if ext in (".txt", ".md"):
        text = content.decode("utf-8-sig")
        first = next((ln.lstrip("# ").strip() for ln in text.splitlines() if ln.strip()), stem)
        return ParsedDocument(text=text, title=first[:200] if ext == ".md" else stem)

    if ext == ".csv":
        reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig")))
        rows = []
        for i, row in enumerate(reader, 1):
            fields = "; ".join(f"{k}: {v}" for k, v in row.items() if k)
            rows.append(f"Record {i} — {fields}")
        return ParsedDocument(text="\n".join(rows), title=stem)

    if ext == ".json":
        data = json.loads(content.decode("utf-8-sig"))
        return ParsedDocument(text="\n".join(_flatten_json(data)), title=stem)

    if ext in (".html", ".htm"):
        p = _TextHTMLParser()
        p.feed(content.decode("utf-8-sig"))
        text = re.sub(r"\n\s*\n+", "\n\n", "".join(p.parts))
        return ParsedDocument(text=text.strip(), title=(p.title.strip() or stem)[:200])

    if ext == ".pdf":
        try:
            from pypdf import PdfReader
        except ImportError as e:  # pragma: no cover
            raise IngestionValidationError("PDF support requires the 'pypdf' package") from e
        reader = PdfReader(io.BytesIO(content))
        if reader.is_encrypted:
            raise IngestionValidationError("Encrypted PDFs are not supported")
        pages = [page.extract_text() or "" for page in reader.pages]
        meta_title = (reader.metadata.title if reader.metadata else None) or stem
        return ParsedDocument(text="\n\n".join(pages), title=str(meta_title)[:200], pages=len(pages))

    if ext == ".docx":
        try:
            import docx  # python-docx
        except ImportError as e:  # pragma: no cover
            raise IngestionValidationError("DOCX support requires the 'python-docx' package") from e
        d = docx.Document(io.BytesIO(content))
        paras = [p.text for p in d.paragraphs if p.text.strip()]
        for table in d.tables:
            for row in table.rows:
                paras.append(" | ".join(c.text.strip() for c in row.cells))
        title = d.core_properties.title or stem
        return ParsedDocument(text="\n".join(paras), title=title[:200])

    raise IngestionValidationError(f"No parser for '{ext}'")
