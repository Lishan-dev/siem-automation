"""Shared pytest fixtures.

All tests use an isolated in-memory SQLite database (a fresh engine per test)
and synthetic data only - no real hosts, users, or credentials.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from siem.database.connection import Base, create_all_tables, get_engine, get_session_factory, init_engine
from siem.models.event import EventIn, EventType, Severity


@pytest.fixture()
def db_session():
    """A fresh, isolated in-memory SQLite session for each test."""
    init_engine("sqlite:///:memory:", echo=False)
    create_all_tables()
    session_factory = get_session_factory()
    session = session_factory()
    yield session
    session.close()
    Base.metadata.drop_all(bind=get_engine())


@pytest.fixture()
def api_client(monkeypatch, tmp_path):
    """A TestClient wired to an isolated temp SQLite DB file and auth disabled
    for straightforward endpoint testing (auth behavior is covered separately)."""
    db_path = tmp_path / "test_siem.db"
    monkeypatch.setenv("SIEM_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SIEM_API_REQUIRE_AUTH", "false")

    from siem.utils.config import get_config

    get_config.cache_clear()

    import siem.main as main_module

    app = main_module.create_app()
    with TestClient(app) as client:
        yield client

    get_config.cache_clear()


def make_event_in(**overrides) -> EventIn:
    defaults = dict(
        timestamp=datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC),
        source="test-source",
        source_type="test",
        event_type=EventType.AUTH_FAILURE,
        severity=Severity.LOW,
        username="alice",
        source_ip="203.0.113.10",
        hostname="host01.test.local",
        message="test event",
    )
    defaults.update(overrides)
    return EventIn(**defaults)
