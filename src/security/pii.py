"""PII detection & redaction (log/audit hygiene + optional input/output guardrail).

Covers common global identifiers plus Indian ones relevant to BFSI clients (PAN, Aadhaar, IFSC,
UPI IDs). Extend ``PII_PATTERNS`` per client; each entry is (label, compiled regex, validator).
"""

from __future__ import annotations

import re
from typing import Callable, Optional


def _luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


PII_PATTERNS: list[tuple[str, re.Pattern, Optional[Callable[[str], bool]]]] = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), _luhn_ok),
    ("AADHAAR", re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"), None),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), None),
    ("IFSC", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), None),
    ("UPI", re.compile(r"\b[\w.-]{2,}@(?:ok)?(?:upi|ybl|paytm|axl|ibl|sbi|icici|hdfcbank)\b", re.I), None),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?91[ -]?)?[6-9]\d{9}(?!\d)"), None),
]


def find_pii(text: str) -> list[str]:
    found = []
    for label, pattern, validator in PII_PATTERNS:
        for m in pattern.finditer(text or ""):
            if validator is None or validator(m.group(0)):
                found.append(label)
                break
    return found


def redact_pii(text: str) -> str:
    if not text:
        return text or ""
    out = text
    for label, pattern, validator in PII_PATTERNS:
        out = pattern.sub(
            lambda m, lbl=label, val=validator: f"[{lbl}]" if val is None or val(m.group(0)) else m.group(0), out
        )
    return out
