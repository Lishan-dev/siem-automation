"""Parser for a simplified, exported Windows Security event log format.

Many log shippers (e.g. Winlogbeat, custom PowerShell exporters) can emit
Windows events as flat ``key=value`` lines. This parser targets that common
shape rather than raw binary EVTX, keeping the dependency footprint minimal.

Example line:
    EventID=4625 TimeCreated="2026-08-11T10:15:03Z" Computer=WIN-DC01
    TargetUserName=jsmith IpAddress=203.0.113.10 LogonType=3
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from siem.models.event import EventIn, EventType, Severity
from siem.parsers.base import BaseParser, ParseError

_KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')

# Common Windows Security event IDs relevant to authentication/privilege monitoring.
_FAILED_LOGON = "4625"
_SUCCESS_LOGON = "4624"
_PRIVILEGED_LOGON = "4672"
_USER_ADDED_TO_GROUP = "4728"  # added to a global security group (e.g. Domain Admins)


class WindowsEventParser(BaseParser):
    source_type = "windows_event"

    def parse_line(self, line: str, *, source: str) -> EventIn | None:
        line = line.strip()
        if not line:
            return None

        pairs = dict(_KV_RE.findall(line))
        if not pairs or "EventID" not in pairs:
            raise ParseError(f"Line is missing EventID / not key=value format: {line[:120]!r}")

        fields = {k: v.strip('"') for k, v in pairs.items()}
        event_id = fields.get("EventID", "")

        ts_raw = fields.get("TimeCreated")
        try:
            ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")) if ts_raw else None
            if ts and ts.tzinfo is None:
                ts = ts.replace(tzinfo=UTC)
        except ValueError as exc:
            raise ParseError(f"Invalid TimeCreated in Windows event line: {line[:120]!r}") from exc

        base_kwargs = dict(
            timestamp=ts,
            source=source,
            source_type=self.source_type,
            hostname=fields.get("Computer"),
            username=fields.get("TargetUserName") or fields.get("SubjectUserName"),
            source_ip=fields.get("IpAddress") if fields.get("IpAddress") not in ("-", "") else None,
            message=line,
            raw_log=line,
            metadata={"event_id": event_id, "logon_type": fields.get("LogonType")},
        )

        if event_id == _FAILED_LOGON:
            return EventIn(
                event_type=EventType.AUTH_FAILURE,
                severity=Severity.LOW,
                action="logon",
                status="failure",
                **base_kwargs,
            )
        if event_id == _SUCCESS_LOGON:
            return EventIn(
                event_type=EventType.AUTH_SUCCESS,
                severity=Severity.INFO,
                action="logon",
                status="success",
                **base_kwargs,
            )
        if event_id == _PRIVILEGED_LOGON:
            return EventIn(
                event_type=EventType.PRIVILEGE_CHANGE,
                severity=Severity.MEDIUM,
                action="special_privileges_assigned",
                status="success",
                **base_kwargs,
            )
        if event_id == _USER_ADDED_TO_GROUP:
            return EventIn(
                event_type=EventType.PRIVILEGE_CHANGE,
                severity=Severity.HIGH,
                action="added_to_security_group",
                status="changed",
                **base_kwargs,
            )

        return EventIn(
            event_type=EventType.SYSTEM,
            severity=Severity.INFO,
            action=f"windows_event_{event_id}",
            **base_kwargs,
        )
