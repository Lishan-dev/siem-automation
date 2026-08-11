"""Event service: validates, stores, and triggers detection for security events."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy.orm import Session

from siem.database.repository import DuplicateEventError, EventRepository
from siem.detection.correlation import CorrelationEngine
from siem.detection.engine import DetectionEngine
from siem.models.event import EventIn, EventORM
from siem.utils.logging import get_logger

logger = get_logger(__name__)


class EventIngestResult:
    def __init__(self, event: EventORM | None, duplicate: bool, alert_ids: list[str]):
        self.event = event
        self.duplicate = duplicate
        self.alert_ids = alert_ids


class EventService:
    def __init__(
        self,
        db: Session,
        detection_engine: DetectionEngine | None = None,
        correlation_engine: CorrelationEngine | None = None,
    ):
        self.db = db
        self.repo = EventRepository(db)
        self.detection_engine = detection_engine
        self.correlation_engine = correlation_engine

    def ingest(self, event_in: EventIn) -> EventIngestResult:
        """Store a normalized event and run detection/correlation against it.

        Duplicate event_ids are handled gracefully (not treated as a fatal
        error) so replayed/retried ingestion doesn't crash the pipeline.
        """
        try:
            event = self.repo.create(**event_in.to_orm_kwargs())
        except DuplicateEventError:
            self.db.rollback()
            logger.info("Duplicate event ignored: event_id=%s", event_in.event_id)
            return EventIngestResult(event=None, duplicate=True, alert_ids=[])

        self.db.commit()
        self.db.refresh(event)

        alert_ids: list[str] = []
        if self.detection_engine is not None:
            try:
                alert_ids = self.detection_engine.evaluate_event(self.db, event)
                self.db.commit()
            except Exception:  # noqa: BLE001 - detection failures must not break ingestion
                self.db.rollback()
                logger.exception("Detection engine failed evaluating event %s", event.event_id)
                alert_ids = []

            if alert_ids and self.correlation_engine is not None:
                from siem.database.repository import AlertRepository

                alert_repo = AlertRepository(self.db)
                for alert_id in list(alert_ids):
                    alert = alert_repo.get_by_alert_id(alert_id)
                    if alert is None:
                        continue
                    try:
                        correlated_id = self.correlation_engine.evaluate(self.db, alert)
                        self.db.commit()
                        if correlated_id:
                            alert_ids.append(correlated_id)
                    except Exception:  # noqa: BLE001
                        self.db.rollback()
                        logger.exception("Correlation engine failed for alert %s", alert_id)

        return EventIngestResult(event=event, duplicate=False, alert_ids=alert_ids)

    def search(self, **filters) -> tuple[list[EventORM], int]:
        return self.repo.search(**filters)

    def apply_retention(self, retention_days: int, now: datetime | None = None) -> int:
        from datetime import UTC
        from datetime import datetime as dt
        from datetime import timedelta

        cutoff = (now or dt.now(UTC)) - timedelta(days=retention_days)
        deleted = self.repo.delete_older_than(cutoff)
        self.db.commit()
        return deleted
