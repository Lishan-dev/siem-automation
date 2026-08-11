"""Data-access layer. All queries use SQLAlchemy's ORM query builder, which
parameterizes values automatically and prevents SQL injection - no raw/string
-interpolated SQL is used anywhere in this module.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from siem.models.alert import AlertORM
from siem.models.event import EventORM


class DuplicateEventError(Exception):
    """Raised when an event with the same event_id already exists."""


class EventRepository:
    def __init__(self, db: Session):
        self.db = db

    def create(self, **kwargs: Any) -> EventORM:
        event = EventORM(**kwargs)
        self.db.add(event)
        try:
            self.db.flush()
        except IntegrityError as exc:
            self.db.rollback()
            raise DuplicateEventError(
                f"Event with event_id={kwargs.get('event_id')!r} already exists"
            ) from exc
        return event

    def get_by_event_id(self, event_id: str) -> EventORM | None:
        stmt = select(EventORM).where(EventORM.event_id == event_id)
        return self.db.execute(stmt).scalar_one_or_none()

    def search(
        self,
        *,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        event_type: str | None = None,
        source_ip: str | None = None,
        destination_ip: str | None = None,
        username: str | None = None,
        hostname: str | None = None,
        severity: str | None = None,
        source_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[EventORM], int]:
        stmt = select(EventORM)
        filters = []
        if start_time is not None:
            filters.append(EventORM.timestamp >= start_time)
        if end_time is not None:
            filters.append(EventORM.timestamp <= end_time)
        if event_type is not None:
            filters.append(EventORM.event_type == event_type)
        if source_ip is not None:
            filters.append(EventORM.source_ip == source_ip)
        if destination_ip is not None:
            filters.append(EventORM.destination_ip == destination_ip)
        if username is not None:
            filters.append(EventORM.username == username)
        if hostname is not None:
            filters.append(EventORM.hostname == hostname)
        if severity is not None:
            filters.append(EventORM.severity == severity)
        if source_type is not None:
            filters.append(EventORM.source_type == source_type)
        for f in filters:
            stmt = stmt.where(f)

        count_stmt = select(EventORM.id)
        for f in filters:
            count_stmt = count_stmt.where(f)
        total = len(self.db.execute(count_stmt).all())

        stmt = stmt.order_by(EventORM.timestamp.desc()).offset(offset).limit(limit)
        results = list(self.db.execute(stmt).scalars().all())
        return results, total

    def recent_by_group(
        self,
        *,
        event_type: str,
        group_filters: dict[str, str],
        since: datetime,
    ) -> list[EventORM]:
        """Fetch events of a given type matching group filters since a timestamp.

        Used by the detection engine for threshold/window rule evaluation.
        """
        stmt = select(EventORM).where(
            EventORM.event_type == event_type, EventORM.timestamp >= since
        )
        for field_name, value in group_filters.items():
            column = getattr(EventORM, field_name, None)
            if column is not None:
                stmt = stmt.where(column == value)
        stmt = stmt.order_by(EventORM.timestamp.asc())
        return list(self.db.execute(stmt).scalars().all())

    def count_since(self, *, since: datetime) -> int:
        stmt = select(EventORM.id).where(EventORM.timestamp >= since)
        return len(self.db.execute(stmt).all())

    def delete_older_than(self, cutoff: datetime) -> int:
        stmt = select(EventORM).where(EventORM.timestamp < cutoff)
        rows = list(self.db.execute(stmt).scalars().all())
        for row in rows:
            self.db.delete(row)
        return len(rows)


class AlertRepository:
    def __init__(self, db: Session):
        self.db = db

    def create(self, **kwargs: Any) -> AlertORM:
        alert = AlertORM(**kwargs)
        self.db.add(alert)
        self.db.flush()
        return alert

    def get_by_alert_id(self, alert_id: str) -> AlertORM | None:
        stmt = select(AlertORM).where(AlertORM.alert_id == alert_id)
        return self.db.execute(stmt).scalar_one_or_none()

    def find_recent_duplicate(
        self, *, rule_id: str, group_key: str, since: datetime
    ) -> AlertORM | None:
        """Find an existing alert for the same rule+group within a dedup window.

        Filters by rule_id/time in the database, then matches the group_key in
        Python for portability across SQLite/PostgreSQL JSON implementations.
        """
        stmt = (
            select(AlertORM)
            .where(AlertORM.rule_id == rule_id, AlertORM.timestamp >= since)
            .order_by(AlertORM.timestamp.desc())
        )
        candidates = self.db.execute(stmt).scalars().all()
        for candidate in candidates:
            if candidate.alert_metadata.get("group_key") == group_key:
                return candidate
        return None

    def search(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        source_ip: str | None = None,
        username: str | None = None,
        rule_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AlertORM], int]:
        stmt = select(AlertORM)
        filters = []
        if severity is not None:
            filters.append(AlertORM.severity == severity)
        if status is not None:
            filters.append(AlertORM.status == status)
        if start_time is not None:
            filters.append(AlertORM.timestamp >= start_time)
        if end_time is not None:
            filters.append(AlertORM.timestamp <= end_time)
        if source_ip is not None:
            filters.append(AlertORM.source_ip == source_ip)
        if username is not None:
            filters.append(AlertORM.username == username)
        if rule_id is not None:
            filters.append(AlertORM.rule_id == rule_id)
        for f in filters:
            stmt = stmt.where(f)

        count_stmt = select(AlertORM.id)
        for f in filters:
            count_stmt = count_stmt.where(f)
        total = len(self.db.execute(count_stmt).all())

        stmt = stmt.order_by(AlertORM.timestamp.desc()).offset(offset).limit(limit)
        results = list(self.db.execute(stmt).scalars().all())
        return results, total

    def update_status(self, alert: AlertORM, status: str) -> AlertORM:
        alert.status = status
        self.db.flush()
        return alert

    def stats_by_severity(self) -> dict[str, int]:
        stmt = select(AlertORM.severity, AlertORM.id)
        rows = self.db.execute(stmt).all()
        counts: dict[str, int] = {}
        for severity, _id in rows:
            counts[severity] = counts.get(severity, 0) + 1
        return counts
