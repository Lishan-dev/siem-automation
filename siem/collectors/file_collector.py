"""File-based log collector.

Reads log files and hands each parsed line to a callback for normalization
and storage. Supports:
  - Reading a file once, start to finish.
  - Following (tailing) a file for newly appended lines, with configurable
    polling interval.
  - Graceful handling of files that are rotated (truncated/replaced) or
    temporarily missing.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from siem.models.event import EventIn
from siem.parsers.base import BaseParser, ParseError
from siem.utils.logging import get_logger

logger = get_logger(__name__)

EventCallback = Callable[[EventIn, str], None]  # (event, source) -> None


class FileCollector:
    """Collects log lines from a single file on disk."""

    def __init__(self, path: str | Path, parser: BaseParser, *, poll_interval: float = 2.0):
        self.path = Path(path)
        self.parser = parser
        self.poll_interval = poll_interval
        self._inode: int | None = None
        self._position: int = 0

    def read_all(self) -> Iterator[str]:
        """Read the entire file once, from the beginning, yielding raw lines."""
        if not self.path.exists():
            logger.warning("File collector target does not exist: %s", self.path)
            return
        with self.path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                yield line.rstrip("\n")

    def _file_changed_or_rotated(self) -> bool:
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return False
        if self._inode is None:
            self._inode = stat.st_ino
            return False
        rotated = stat.st_ino != self._inode or stat.st_size < self._position
        if rotated:
            logger.info("Detected log rotation for %s; resuming from start of new file", self.path)
            self._inode = stat.st_ino
            self._position = 0
        return rotated

    def follow(self, stop_flag: Callable[[], bool] | None = None) -> Iterator[str]:
        """Follow the file for newly appended lines, similar to `tail -F`.

        Yields raw lines as they are appended. Handles missing/rotated files
        gracefully by retrying on the polling interval rather than raising.
        `stop_flag` is an optional callable that returns True to stop following.
        """
        while True:
            if stop_flag and stop_flag():
                return
            if not self.path.exists():
                time.sleep(self.poll_interval)
                continue

            self._file_changed_or_rotated()
            try:
                with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(self._position)
                    for line in fh:
                        self._position = fh.tell()
                        yield line.rstrip("\n")
            except OSError as exc:
                logger.warning("Error reading %s: %s", self.path, exc)

            time.sleep(self.poll_interval)

    def parse_and_emit(self, lines: Iterator[str], on_event: EventCallback, *, source: str) -> int:
        """Parse each line and invoke on_event with the parsed EventIn (via callback
        chain in the caller); malformed lines are logged and skipped without
        stopping processing of subsequent lines. Returns count of lines processed.
        """
        count = 0
        for line in lines:
            if not line.strip():
                continue
            try:
                event = self.parser.parse_line(line, source=source)
            except ParseError as exc:
                logger.warning("Failed to parse line from %s: %s", source, exc)
                continue
            except Exception:  # noqa: BLE001 - never let one bad line crash the collector
                logger.exception("Unexpected error parsing line from %s", source)
                continue
            if event is not None:
                on_event(event, source)
            count += 1
        return count


def resolve_source_label(path: str | Path) -> str:
    """Human-readable source label for a file path, used in normalized events."""
    p = Path(path)
    try:
        return str(p.resolve())
    except OSError:
        return os.fspath(p)
