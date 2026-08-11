"""Tests for the detection engine and risk scoring."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from siem.database.repository import AlertRepository, EventRepository
from siem.detection.engine import DetectionEngine
from siem.detection.rules import load_rules_from_directory
from siem.detection.severity import score_alert, score_to_band
from siem.models.event import EventType, Severity
from tests.conftest import make_event_in


def _ingest(db, event_in):
    repo = EventRepository(db)
    event = repo.create(**event_in.to_orm_kwargs())
    db.commit()
    db.refresh(event)
    return event


class TestBruteForceDetection:
    def test_five_failures_triggers_alert(self, db_session):
        engine = DetectionEngine(load_rules_from_directory("rules"))
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        alert_ids: list[str] = []
        for i in range(5):
            event = _ingest(
                db_session,
                make_event_in(
                    event_id=f"bf-{i}",
                    timestamp=base + timedelta(seconds=i * 10),
                    username="alice",
                    source_ip="203.0.113.10",
                ),
            )
            alert_ids = engine.evaluate_event(db_session, event)
            db_session.commit()
        assert alert_ids, "expected an alert after the 5th failure"

        alert_repo = AlertRepository(db_session)
        alert = alert_repo.get_by_alert_id(alert_ids[0])
        assert alert.rule_id == "AUTH-BRUTE-001"
        assert alert.severity == "high"

    def test_four_failures_does_not_trigger(self, db_session):
        engine = DetectionEngine(load_rules_from_directory("rules"))
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        alert_ids: list[str] = []
        for i in range(4):
            event = _ingest(
                db_session,
                make_event_in(
                    event_id=f"bf-under-{i}",
                    timestamp=base + timedelta(seconds=i * 10),
                    username="bob",
                    source_ip="203.0.113.11",
                ),
            )
            alert_ids = engine.evaluate_event(db_session, event)
        assert not alert_ids

    def test_failures_outside_window_do_not_trigger(self, db_session):
        engine = DetectionEngine(load_rules_from_directory("rules"))
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        alert_ids: list[str] = []
        for i in range(5):
            event = _ingest(
                db_session,
                make_event_in(
                    event_id=f"bf-spread-{i}",
                    timestamp=base + timedelta(seconds=i * 400),  # 400s apart > 300s window
                    username="carol",
                    source_ip="203.0.113.12",
                ),
            )
            alert_ids = engine.evaluate_event(db_session, event)
        assert not alert_ids


class TestPasswordSprayingDetection:
    def test_many_users_same_source_triggers(self, db_session):
        engine = DetectionEngine(load_rules_from_directory("rules"))
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        alert_ids: list[str] = []
        for i in range(8):
            event = _ingest(
                db_session,
                make_event_in(
                    event_id=f"spray-{i}",
                    timestamp=base + timedelta(seconds=i * 5),
                    username=f"user{i % 6}",  # 6 distinct usernames
                    source_ip="198.51.100.5",
                ),
            )
            alert_ids = engine.evaluate_event(db_session, event)
        assert any(
            AlertRepository(db_session).get_by_alert_id(a).rule_id == "AUTH-SPRAY-001"
            for a in alert_ids
        )


class TestPortScanDetection:
    def test_many_distinct_ports_triggers(self, db_session):
        engine = DetectionEngine(load_rules_from_directory("rules"))
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        alert_ids: list[str] = []
        for i in range(15):
            event = _ingest(
                db_session,
                make_event_in(
                    event_id=f"scan-{i}",
                    timestamp=base + timedelta(seconds=i),
                    event_type=EventType.NETWORK_CONNECTION,
                    username=None,
                    source_ip="198.51.100.42",
                    destination_ip="192.0.2.10",
                    destination_port=1000 + i,
                    severity=Severity.INFO,
                ),
            )
            alert_ids = engine.evaluate_event(db_session, event)
        assert alert_ids
        alert = AlertRepository(db_session).get_by_alert_id(alert_ids[0])
        assert alert.rule_id == "NET-SCAN-001"


class TestPrivilegeEscalationDetection:
    def test_single_privilege_change_triggers(self, db_session):
        engine = DetectionEngine(load_rules_from_directory("rules"))
        event = _ingest(
            db_session,
            make_event_in(
                event_id="priv-1",
                event_type=EventType.PRIVILEGE_CHANGE,
                severity=Severity.HIGH,
                username="alice",
                hostname="host01.test.local",
            ),
        )
        alert_ids = engine.evaluate_event(db_session, event)
        assert alert_ids
        alert = AlertRepository(db_session).get_by_alert_id(alert_ids[0])
        assert alert.rule_id == "PRIV-ESC-001"


class TestAlertDeduplication:
    def test_duplicate_matches_do_not_create_second_alert(self, db_session):
        engine = DetectionEngine(load_rules_from_directory("rules"))
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        alert_ids_first = []
        for i in range(5):
            event = _ingest(
                db_session,
                make_event_in(
                    event_id=f"dedup-{i}",
                    timestamp=base + timedelta(seconds=i * 10),
                    username="dedupuser",
                    source_ip="203.0.113.20",
                ),
            )
            alert_ids_first = engine.evaluate_event(db_session, event)
        assert alert_ids_first

        # A 6th failure for the same group within the dedup window should not
        # create a second AUTH-BRUTE-001 alert.
        event6 = _ingest(
            db_session,
            make_event_in(
                event_id="dedup-5",
                timestamp=base + timedelta(seconds=60),
                username="dedupuser",
                source_ip="203.0.113.20",
            ),
        )
        alert_ids_second = engine.evaluate_event(db_session, event6)
        assert not alert_ids_second

        alerts, total = AlertRepository(db_session).search(rule_id="AUTH-BRUTE-001")
        assert total == 1


class TestRiskScoring:
    def test_higher_severity_scores_higher(self):
        low = score_alert(base_severity="low", event_count=1, threshold=1)
        critical = score_alert(base_severity="critical", event_count=1, threshold=1)
        assert critical > low

    def test_more_events_over_threshold_increases_score(self):
        few = score_alert(base_severity="high", event_count=5, threshold=5)
        many = score_alert(base_severity="high", event_count=20, threshold=5)
        assert many > few

    def test_correlation_bonus_applied(self):
        base = score_alert(base_severity="high", event_count=5, threshold=5)
        correlated = score_alert(base_severity="high", event_count=5, threshold=5, correlated=True)
        assert correlated > base

    def test_score_clamped_to_valid_range(self):
        score = score_alert(
            base_severity="critical", event_count=1000, threshold=1,
            distinct_accounts=50, distinct_hosts=50, correlated=True,
        )
        assert 1 <= score <= 100

    def test_score_band_boundaries(self):
        assert score_to_band(10) == "low"
        assert score_to_band(31) == "medium"
        assert score_to_band(61) == "high"
        assert score_to_band(81) == "critical"
