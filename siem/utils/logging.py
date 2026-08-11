"""Structured application logging.

Emits JSON log lines with timestamp, level, logger name, message, and an
optional request_id. Never log passwords, API keys, tokens, or other secrets -
callers are responsible for keeping sensitive values out of log messages.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime

_REDACT_KEYS = {"password", "api_key", "apikey", "token", "secret", "authorization"}


class JsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        request_id = getattr(record, "request_id", None)
        if request_id:
            payload["request_id"] = request_id
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def redact(data: dict) -> dict:
    """Return a copy of a dict with sensitive keys redacted, for safe logging."""
    redacted = {}
    for key, value in data.items():
        if key.lower() in _REDACT_KEYS:
            redacted[key] = "***REDACTED***"
        elif isinstance(value, dict):
            redacted[key] = redact(value)
        else:
            redacted[key] = value
    return redacted


def configure_logging(level: str = "INFO", json_format: bool = True) -> None:
    """Configure root logging handlers. Safe to call multiple times (idempotent)."""
    root = logging.getLogger()
    root.setLevel(level.upper())

    # Avoid duplicate handlers if called more than once (e.g. in tests).
    root.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    if json_format:
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
    root.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
