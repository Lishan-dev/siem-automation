"""Tests for the correlation engine (multi-stage attack chain detection)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from siem.database.repository import AlertRepository, EventRepository
from siem.detection.correlation import CorrelationEngine
from siem.detection.engine import DetectionEngine
from siem.detection.rules import load_rules_from_directory
from siem.models.event import EventType, Severity
from tests.conftest import make_event_in


def _ingest(db, event_in):
    repo = EventRepository(db)
    event = repo.create(**event_in.to_orm_kwargs())
    db.commit()
    db.refresh(event)
    return event


def _run_chain(db_session, username: str, source_ip: str):
    """Simulate: 5 failed logins -> successful login -> privilege escalation,
    all for the same username, and return all alert_ids generated along the way."""
    detection_engine = DetectionEngine(load_rules_from_directory("rules"))
    correlation_engine = CorrelationEngine(window_seconds=900)
    alert_repo = AlertRepository(db_session)
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    all_alert_ids: list[str] = []

    for i in range(5):
        event = _ingest(
            db_session,
            make_event_in(
                event_id=f"chain-fail-{username}-{i}",
                timestamp=base + timedelta(seconds=i * 10),
                username=username,
                source_ip=source_ip,
                event_type=EventType.AUTH_FAILURE,
            ),
        )
        ids = detection_engine.evaluate_event(db_session, event)
        all_alert_ids.extend(ids)

    success_event = _ingest(
        db_session,
        make_event_in(
            event_id=f"chain-success-{username}",
            timestamp=base + timedelta(seconds=60),
            username=username,
            source_ip=source_ip,
            event_type=EventType.AUTH_SUCCESS,
            severity=Severity.INFO,
        ),
    )
    ids = detection_engine.evaluate_event(db_session, success_event)
    all_alert_ids.extend(ids)

    priv_event = _ingest(
        db_session,
        make_event_in(
            event_id=f"chain-priv-{username}",
            timestamp=base + timedelta(seconds=90),
            username=username,
            source_ip=source_ip,
            event_type=EventType.PRIVILEGE_CHANGE,
            severity=Severity.HIGH,
        ),
    )
    ids = detection_engine.evaluate_event(db_session, priv_event)
    all_alert_ids.extend(ids)

    for alert_id in list(ids):
        alert = alert_repo.get_by_alert_id(alert_id)
        if alert is not None:
            correlated_id = correlation_engine.evaluate(db_session, alert)
            if correlated_id:
                all_alert_ids.append(correlated_id)

    return all_alert_ids


class TestCorrelationEngine:
    def test_full_chain_produces_correlated_alert(self, db_session):
        alert_ids = _run_chain(db_session, username="chainuser1", source_ip="203.0.113.30")
        alert_repo = AlertRepository(db_session)
        rule_ids = {alert_repo.get_by_alert_id(a).rule_id for a in alert_ids if alert_repo.get_by_alert_id(a)}
        assert "CORRELATED-INCIDENT" in rule_ids

    def test_correlated_alert_is_critical_and_has_related_events(self, db_session):
        alert_ids = _run_chain(db_session, username="chainuser2", source_ip="203.0.113.31")
        alert_repo = AlertRepository(db_session)
        correlated = [
            alert_repo.get_by_alert_id(a)
            for a in alert_ids
            if alert_repo.get_by_alert_id(a) and alert_repo.get_by_alert_id(a).rule_id == "CORRELATED-INCIDENT"
        ]
        assert correlated
        alert = correlated[0]
        assert alert.severity == "critical"
        assert len(alert.related_event_ids) > 0

    def test_correlation_is_not_duplicated(self, db_session):
        """Running evaluate() again for the same completed chain must not create
        a second correlated alert."""
        detection_engine = DetectionEngine(load_rules_from_directory("rules"))
        correlation_engine = CorrelationEngine(window_seconds=900)
        alert_repo = AlertRepository(db_session)

        alert_ids = _run_chain(db_session, username="chainuser3", source_ip="203.0.113.32")
        priv_alerts = [
            alert_repo.get_by_alert_id(a)
            for a in alert_ids
            if alert_repo.get_by_alert_id(a) and alert_repo.get_by_alert_id(a).rule_id == "PRIV-ESC-001"
        ]
        assert priv_alerts
        # Evaluate correlation again for the same priv-esc alert.
        second_result = correlation_engine.evaluate(db_session, priv_alerts[0])
        assert second_result is None

        _, total = alert_repo.search(rule_id="CORRELATED-INCIDENT")
        assert total == 1

    def test_incomplete_chain_does_not_correlate(self, db_session):
        """Only failed logins (no success/priv-esc) must not produce a correlated alert."""
        detection_engine = DetectionEngine(load_rules_from_directory("rules"))
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        for i in range(5):
            event = _ingest(
                db_session,
                make_event_in(
                    event_id=f"incomplete-{i}",
                    timestamp=base + timedelta(seconds=i * 10),
                    username="incompleteuser",
                    source_ip="203.0.113.33",
                ),
            )
            detection_engine.evaluate_event(db_session, event)

        alert_repo = AlertRepository(db_session)
        _, total = alert_repo.search(rule_id="CORRELATED-INCIDENT")
        assert total == 0
