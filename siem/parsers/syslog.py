"""Parser for generic syslog-formatted lines (RFC 3164 style).

Example line:
    Aug 11 10:15:03 webserver01 sshd[1234]: Connection from 198.51.100.23 port 51522
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from siem.models.event import EventIn, EventType, Severity
from siem.parsers.base import BaseParser, ParseError

_SYSLOG_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[\w./-]+)(\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)


class SyslogParser(BaseParser):
    source_type = "syslog"

    def parse_line(self, line: str, *, source: str) -> EventIn | None:
        line = line.strip()
        if not line:
            return None

        match = _SYSLOG_RE.match(line)
        if not match:
            raise ParseError(f"Line does not match syslog format: {line[:120]!r}")

        try:
            year = datetime.now(UTC).year
            ts = datetime.strptime(
                f"{year} {match['month']} {match['day']} {match['time']}", "%Y %b %d %H:%M:%S"
            ).replace(tzinfo=UTC)
        except ValueError as exc:
            raise ParseError(f"Invalid syslog timestamp in line: {line[:120]!r}") from exc

        message = match["msg"]
        ip_match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", message)

        return EventIn(
            timestamp=ts,
            source=source,
            source_type=self.source_type,
            event_type=EventType.SYSTEM,
            severity=Severity.INFO,
            hostname=match["host"],
            process_name=match["process"],
            message=message,
            raw_log=line,
            source_ip=ip_match.group(1) if ip_match else None,
        )
