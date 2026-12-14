"""Root logging filter that redacts PII from every log record (DPDP Act / OWASP A09 hygiene)."""

from __future__ import annotations

import logging

from src.security.pii import redact_pii


class PIIRedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
            redacted = redact_pii(message)
            if redacted != message:
                record.msg, record.args = redacted, None
        except Exception:
            pass
        return True


def install_pii_log_filter() -> None:
    f = PIIRedactionFilter()
    root = logging.getLogger()
    for handler in root.handlers:
        if not any(isinstance(x, PIIRedactionFilter) for x in handler.filters):
            handler.addFilter(f)
