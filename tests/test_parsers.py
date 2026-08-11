"""Tests for log parsers and event validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from siem.models.event import EventIn, EventType, Severity
from siem.parsers.auth import LinuxAuthParser
from siem.parsers.base import ParseError
from siem.parsers.syslog import SyslogParser
from siem.parsers.windows import WindowsEventParser


class TestEventValidation:
    def test_valid_event_round_trips(self):
        event = EventIn(
            source="unit-test",
            source_type="test",
            event_type=EventType.AUTH_FAILURE,
            username="alice",
            source_ip="203.0.113.10",
        )
        assert event.event_type == EventType.AUTH_FAILURE
        assert event.timestamp.tzinfo is not None

    def test_missing_required_field_rejected(self):
        with pytest.raises(ValidationError):
            EventIn(source_type="test", event_type=EventType.AUTH_FAILURE)  # missing 'source'

    def test_invalid_event_type_rejected(self):
        with pytest.raises(ValidationError):
            EventIn(source="x", source_type="test", event_type="not_a_real_type")

    def test_invalid_port_rejected(self):
        with pytest.raises(ValidationError):
            EventIn(
                source="x", source_type="test", event_type=EventType.NETWORK_CONNECTION,
                destination_port=99999,
            )

    def test_naive_timestamp_is_assumed_utc(self):
        from datetime import datetime

        event = EventIn(
            source="x", source_type="test", event_type=EventType.SYSTEM,
            timestamp=datetime(2026, 1, 1, 0, 0, 0),
        )
        assert event.timestamp.tzinfo is not None

    def test_unknown_field_rejected(self):
        with pytest.raises(ValidationError):
            EventIn(
                source="x", source_type="test", event_type=EventType.SYSTEM,
                totally_unexpected_field="oops",
            )


class TestLinuxAuthParser:
    parser = LinuxAuthParser()

    def test_parses_failed_password(self):
        line = "Jan  1 12:00:01 host01 sshd[1234]: Failed password for alice from 203.0.113.10 port 51522"
        event = self.parser.parse_line(line, source="test.log")
        assert event.event_type == EventType.AUTH_FAILURE
        assert event.username == "alice"
        assert event.source_ip == "203.0.113.10"
        assert event.status == "failure"

    def test_parses_accepted_password(self):
        line = "Jan  1 12:00:01 host01 sshd[1234]: Accepted password for bob from 198.51.100.5 port 51522"
        event = self.parser.parse_line(line, source="test.log")
        assert event.event_type == EventType.AUTH_SUCCESS
        assert event.username == "bob"
        assert event.status == "success"

    def test_parses_sudo_command(self):
        line = "Jan  1 12:00:01 host01 sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/ls"
        event = self.parser.parse_line(line, source="test.log")
        assert event.event_type == EventType.PRIVILEGE_CHANGE
        assert event.username == "alice"
        assert event.metadata.get("command") == "/usr/bin/ls"

    def test_parses_usermod_privilege_escalation(self):
        line = "Jan  1 12:00:01 host01 usermod[999]: usermod -aG sudo alice"
        event = self.parser.parse_line(line, source="test.log")
        assert event.event_type == EventType.PRIVILEGE_CHANGE
        assert event.severity == Severity.HIGH

    def test_blank_line_returns_none(self):
        assert self.parser.parse_line("   ", source="test.log") is None

    def test_malformed_line_raises_parse_error(self):
        with pytest.raises(ParseError):
            self.parser.parse_line("this is not a valid auth log line at all", source="test.log")

    def test_unrecognized_but_wellformed_line_is_generic_event(self):
        line = "Jan  1 12:00:01 host01 cron[123]: session opened for user root"
        event = self.parser.parse_line(line, source="test.log")
        assert event is not None
        assert event.event_type == EventType.SYSTEM


class TestSyslogParser:
    parser = SyslogParser()

    def test_parses_generic_syslog_line(self):
        line = "Jan  1 12:00:01 webserver01 nginx[42]: connection from 198.51.100.23"
        event = self.parser.parse_line(line, source="test.log")
        assert event.hostname == "webserver01"
        assert event.source_ip == "198.51.100.23"

    def test_malformed_line_raises(self):
        with pytest.raises(ParseError):
            self.parser.parse_line("not,a,syslog,line", source="test.log")


class TestWindowsEventParser:
    parser = WindowsEventParser()

    def test_parses_failed_logon(self):
        line = (
            'EventID=4625 TimeCreated="2026-01-01T12:00:00Z" Computer=WIN-DC01 '
            "TargetUserName=jsmith IpAddress=203.0.113.10 LogonType=3"
        )
        event = self.parser.parse_line(line, source="test.log")
        assert event.event_type == EventType.AUTH_FAILURE
        assert event.username == "jsmith"
        assert event.hostname == "WIN-DC01"

    def test_parses_group_membership_change(self):
        line = 'EventID=4728 TimeCreated="2026-01-01T12:00:00Z" Computer=WIN-DC01 TargetUserName=jsmith'
        event = self.parser.parse_line(line, source="test.log")
        assert event.event_type == EventType.PRIVILEGE_CHANGE
        assert event.severity == Severity.HIGH

    def test_missing_event_id_raises(self):
        with pytest.raises(ParseError):
            self.parser.parse_line('Computer=WIN-DC01 TargetUserName=jsmith', source="test.log")
