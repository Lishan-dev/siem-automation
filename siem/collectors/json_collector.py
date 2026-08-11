"""Collector/helper for normalized JSON security events.

Two entry points are supported:
  1. The REST API (POST /api/v1/events) validates JSON bodies directly with
     the EventIn Pydantic model - see siem/api/routes_events.py.
  2. This module also supports reading JSON-lines log files (one JSON object
     per line), for environments that write pre-normalized events to disk.
"""

from __future__ import annotations

from collections.abc import Iterator

from pydantic import ValidationError

from siem.models.event import EventIn
from siem.parsers.base import ParseError
from siem.utils.logging import get_logger

logger = get_logger(__name__)


def parse_json_line(line: str) -> EventIn | None:
    """Parse a single JSON-lines log entry into a normalized event.

    Raises ParseError for malformed JSON or events that fail schema
    validation, so callers can skip the line and continue.
    """
    line = line.strip()
    if not line:
        return None
    try:
        return EventIn.model_validate_json(line)
    except ValidationError as exc:
        raise ParseError(f"Invalid JSON event: {exc}") from exc


def parse_json_lines(lines: Iterator[str]) -> Iterator[EventIn]:
    for line in lines:
        try:
            event = parse_json_line(line)
        except ParseError as exc:
            logger.warning("Skipping malformed JSON event line: %s", exc)
            continue
        if event is not None:
            yield event
