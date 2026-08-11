"""Base interface that all log parsers implement."""

from __future__ import annotations

from abc import ABC, abstractmethod

from siem.models.event import EventIn


class ParseError(Exception):
    """Raised when a single log line cannot be parsed. Callers should catch this
    per-line so a single malformed entry doesn't stop processing of the rest of
    the file/stream."""


class BaseParser(ABC):
    """A parser converts one raw log line into a normalized EventIn, or returns
    None if the line should be skipped (e.g. blank lines, unrelated noise)."""

    source_type: str = "generic"

    @abstractmethod
    def parse_line(self, line: str, *, source: str) -> EventIn | None:
        """Parse a single raw log line into a normalized event.

        Raises ParseError if the line looks like it should be parseable for
        this parser but is malformed.
        """
        raise NotImplementedError
