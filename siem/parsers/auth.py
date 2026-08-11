"""Parser for Linux authentication logs (e.g. /var/log/auth.log, sshd/sudo entries).

Recognizes common OpenSSH and sudo message patterns and normalizes them into
authentication_success / authentication_failure / privilege_change events.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from siem.models.event import EventIn, EventType, Severity
from siem.parsers.base import BaseParser, ParseError

_LINE_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[\w./-]+)(\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

_FAILED_PASSWORD_RE = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_ACCEPTED_PASSWORD_RE = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_ACCEPTED_PUBKEY_RE = re.compile(
    r"Accepted publickey for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SUDO_RE = re.compile(
    r"(?P<user>\S+) : .*COMMAND=(?P<command>.+)$"
)
_USERMOD_ADMIN_RE = re.compile(
    r"(usermod|adduser).*(-aG|--append.*sudo|--append.*admin|--append.*wheel)", re.IGNORECASE
)


class LinuxAuthParser(BaseParser):
    source_type = "linux_auth"

    def parse_line(self, line: str, *, source: str) -> EventIn | None:
        line = line.strip()
        if not line:
            return None

        match = _LINE_RE.match(line)
        if not match:
            raise ParseError(f"Line does not match auth-log format: {line[:120]!r}")

        try:
            year = datetime.now(UTC).year
            ts = datetime.strptime(
                f"{year} {match['month']} {match['day']} {match['time']}", "%Y %b %d %H:%M:%S"
            ).replace(tzinfo=UTC)
        except ValueError as exc:
            raise ParseError(f"Invalid timestamp in auth-log line: {line[:120]!r}") from exc

        host = match["host"]
        process = match["process"]
        msg = match["msg"]

        base_kwargs = dict(
            timestamp=ts,
            source=source,
            source_type=self.source_type,
            hostname=host,
            process_name=process,
            message=msg,
            raw_log=line,
        )

        if m := _FAILED_PASSWORD_RE.search(msg):
            return EventIn(
                event_type=EventType.AUTH_FAILURE,
                severity=Severity.LOW,
                username=m["user"],
                source_ip=m["ip"],
                source_port=int(m["port"]),
                action="password_authentication",
                status="failure",
                **base_kwargs,
            )

        if m := (_ACCEPTED_PASSWORD_RE.search(msg) or _ACCEPTED_PUBKEY_RE.search(msg)):
            return EventIn(
                event_type=EventType.AUTH_SUCCESS,
                severity=Severity.INFO,
                username=m["user"],
                source_ip=m["ip"],
                source_port=int(m["port"]),
                action="authentication",
                status="success",
                **base_kwargs,
            )

        if process == "sudo" and (m := _SUDO_RE.search(msg)):
            return EventIn(
                event_type=EventType.PRIVILEGE_CHANGE,
                severity=Severity.MEDIUM,
                username=m["user"],
                action="sudo_command",
                status="executed",
                metadata={"command": m["command"]},
                **base_kwargs,
            )

        if _USERMOD_ADMIN_RE.search(msg):
            return EventIn(
                event_type=EventType.PRIVILEGE_CHANGE,
                severity=Severity.HIGH,
                action="group_membership_change",
                status="changed",
                **base_kwargs,
            )

        # Recognized auth-log line, but not a message type we currently classify
        # into a specific event_type - keep it as a low-noise system event.
        return EventIn(
            event_type=EventType.SYSTEM,
            severity=Severity.INFO,
            action=process,
            status=None,
            **base_kwargs,
        )
