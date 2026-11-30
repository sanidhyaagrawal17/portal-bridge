"""Structured JSON logger for CloudWatch with recursive secret redaction.

Prevents credentials, cookies, CSRF tokens, and auth headers from ever
appearing in AWS CloudWatch Logs.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "csrf_token",
        "csrftoken",
        "cookie",
        "set-cookie",
        "cookies",
        "authorization",
        "api_key",
        "apikey",
        "x-api-key",
        "session_id",
        "sessionid",
        "access_key",
        "secret_access_key",
        "aws_secret_access_key",
        "aws_session_token",
    }
)

_SENSITIVE_VALUE_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"(?i)((?:session|csrf_token|password|token|api_key)=)[^&\s;]+"),
)


def _is_sensitive_key(key: str) -> bool:
    key_norm = key.lower().strip()
    if key_norm.endswith("_count") or key_norm.endswith("_names"):
        return False
    if key_norm in SENSITIVE_KEYS:
        return True
    return any(s in key_norm for s in ("password", "secret", "cookie", "token", "authorization"))


def redact_value(value: Any) -> Any:
    """Recursively redact sensitive keys in dicts/lists and token patterns in strings."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            if _is_sensitive_key(str(k)):
                sanitized[str(k)] = REDACTED
            else:
                sanitized[str(k)] = redact_value(v)
        return sanitized

    if isinstance(value, list):
        return [redact_value(item) for item in value]

    if isinstance(value, tuple):
        return [redact_value(item) for item in value]

    if isinstance(value, str):
        cleaned = value
        for pattern in _SENSITIVE_VALUE_PATTERNS:
            cleaned = pattern.sub(rf"\1{REDACTED}", cleaned)
        return cleaned

    return value


class JsonRedactingFormatter(logging.Formatter):
    """Formats log records as single-line JSON with mandatory secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "level": record.levelname,
            "logger": record.name,
            "message": redact_value(record.getMessage()),
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            payload["context"] = redact_value(extra_fields)
        if record.exc_info:
            payload["exception"] = redact_value(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, ensure_ascii=False)


def get_logger(name: str = "portal_bridge") -> logging.Logger:
    """Return a configured logger that emits secret-safe JSON lines."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonRedactingFormatter())
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger


def log_event(logger: logging.Logger, level: int, message: str, **context: Any) -> None:
    """Log an event with recursively redacted structured context."""
    safe_ctx = redact_value(context)
    safe_msg = redact_value(message)
    logger.log(level, "%s", safe_msg, extra={"extra_fields": safe_ctx})
