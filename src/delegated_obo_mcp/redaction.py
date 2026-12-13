"""Token redaction for logs, audit records, and telemetry attributes."""

from __future__ import annotations

import hashlib
import logging
import re
from typing import Any

# Compact JWS (three base64url segments, header starting with '{"') and generic bearer values.
_JWT_PATTERN = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_BEARER_PATTERN = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}")
_FORM_SECRET_PATTERN = re.compile(
    r"(?i)\b(assertion|client_assertion|subject_token|access_token|refresh_token)=[^&\s]+"
)

REDACTED = "[REDACTED]"


def redact(text: str) -> str:
    """Replace anything that looks like a bearer credential with a fixed marker."""
    text = _JWT_PATTERN.sub(REDACTED, text)
    text = _BEARER_PATTERN.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    return _FORM_SECRET_PATTERN.sub(lambda m: f"{m.group(1)}={REDACTED}", text)


def redact_value(value: Any) -> Any:
    """Recursively redact strings inside dicts, lists, and tuples."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {key: redact_value(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [redact_value(item) for item in value]
    return value


def fingerprint(secret: str) -> str:
    """Return a short, non-reversible identifier for correlating a credential in logs."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:12]


class RedactingFilter(logging.Filter):
    """Logging filter that redacts the formatted message and arguments of every record."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        return True


def get_logger(name: str) -> logging.Logger:
    """Return a logger with the redacting filter attached (idempotent).

    Logger-level filters only see records created by that exact logger, so every module
    obtains its logger through this helper instead of ``logging.getLogger``.
    """
    logger = logging.getLogger(name)
    if not any(isinstance(f, RedactingFilter) for f in logger.filters):
        logger.addFilter(RedactingFilter())
    return logger
