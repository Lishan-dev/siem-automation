"""Tests for the database repository layer."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from siem.database.repository import AlertRepository, DuplicateEventError, EventRepository
from tests.conftest import make_event_in


class TestEventRepository:
    def test_create_and_get_by_event_id(self, db_session):
        repo = EventRepository(db_session)
        event_in = make_event_in(event_id="db-test-1")
        repo.create(**event_in.to_orm_kwargs())
        db_session.commit()

        fetched = repo.get_by_event_id("db-test-1")
        assert fetched is not None
        assert fetched.username == "alice"

    def test_duplicate_event_id_raises(self, db_session):
        repo = EventRepository(db_session)
        event_in = make_event_in(event_id="dup-1")
        repo.create(**event_in.to_orm_kwargs())
        db_session.commit()

        with pytest.raises(DuplicateEventError):
            repo.create(**make_event_in(event_id="dup-1").to_orm_kwargs())

    def test_search_filters_by_username(self, db_session):
        repo = EventRepository(db_session)
        repo.create(**make_event_in(event_id="s1", username="alice").to_orm_kwargs())
        repo.create(**make_event_in(event_id="s2", username="bob").to_orm_kwargs())
        db_session.commit()

        results, total = repo.search(username="alice")
        assert total == 1
        assert results[0].username == "alice"

    def test_search_pagination(self, db_session):
        repo = EventRepository(db_session)
        base = datetime(2026, 1, 1, tzinfo=UTC)
        for i in range(5):
            repo.create(
                **make_event_in(event_id=f"pg-{i}", timestamp=base + timedelta(seconds=i)).to_orm_kwargs()
            )
        db_session.commit()

        page1, total = repo.search(limit=2, offset=0)
        page2, _ = repo.search(limit=2, offset=2)
        assert total == 5
        assert len(page1) == 2
        assert len(page2) == 2
        assert {e.event_id for e in page1}.isdisjoint({e.event_id for e in page2})

    def test_delete_older_than_retention_cutoff(self, db_session):
        repo = EventRepository(db_session)
        old_time = datetime(2020, 1, 1, tzinfo=UTC)
        new_time = datetime(2026, 1, 1, tzinfo=UTC)
        repo.create(**make_event_in(event_id="old-1", timestamp=old_time).to_orm_kwargs())
        repo.create(**make_event_in(event_id="new-1", timestamp=new_time).to_orm_kwargs())
        db_session.commit()

        deleted = repo.delete_older_than(datetime(2025, 1, 1, tzinfo=UTC))
        db_session.commit()
        assert deleted == 1
        assert repo.get_by_event_id("old-1") is None
        assert repo.get_by_event_id("new-1") is not None


class TestAlertRepository:
    def test_create_and_search_by_status(self, db_session):
        repo = AlertRepository(db_session)
        repo.create(
            alert_id="alert-1",
            rule_id="TEST-RULE",
            timestamp=datetime(2026, 1, 1, tzinfo=UTC),
            severity="high",
            title="Test alert",
            description="desc",
            status="NEW",
            risk_score=70,
            related_event_ids=[],
            alert_metadata={"group_key": "a|b"},
        )
        db_session.commit()

        results, total = repo.search(status="NEW")
        assert total == 1
        assert results[0].alert_id == "alert-1"

    def test_find_recent_duplicate(self, db_session):
        repo = AlertRepository(db_session)
        ts = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        repo.create(
            alert_id="dup-alert-1",
            rule_id="TEST-RULE",
            timestamp=ts,
            severity="high",
            title="t",
            description="d",
            status="NEW",
            risk_score=50,
            related_event_ids=[],
            alert_metadata={"group_key": "grp-1"},
        )
        db_session.commit()

        found = repo.find_recent_duplicate(
            rule_id="TEST-RULE", group_key="grp-1", since=ts - timedelta(minutes=1)
        )
        assert found is not None
        assert found.alert_id == "dup-alert-1"

        not_found = repo.find_recent_duplicate(
            rule_id="TEST-RULE", group_key="different-group", since=ts - timedelta(minutes=1)
        )
        assert not_found is None

    def test_update_status(self, db_session):
        repo = AlertRepository(db_session)
        alert = repo.create(
            alert_id="status-alert-1",
            rule_id="TEST-RULE",
            timestamp=datetime(2026, 1, 1, tzinfo=UTC),
            severity="low",
            title="t",
            description="d",
            status="NEW",
            risk_score=20,
            related_event_ids=[],
            alert_metadata={},
        )
        db_session.commit()
        repo.update_status(alert, "RESOLVED")
        db_session.commit()

        refetched = repo.get_by_alert_id("status-alert-1")
        assert refetched.status == "RESOLVED"
