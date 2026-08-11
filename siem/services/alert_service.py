"""Alert service: search, retrieve, and update alerts."""

from __future__ import annotations

from sqlalchemy.orm import Session

from siem.database.repository import AlertRepository
from siem.models.alert import AlertORM, AlertUpdate


class AlertNotFoundError(Exception):
    pass


class AlertService:
    def __init__(self, db: Session):
        self.db = db
        self.repo = AlertRepository(db)

    def get(self, alert_id: str) -> AlertORM:
        alert = self.repo.get_by_alert_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert '{alert_id}' not found")
        return alert

    def search(self, **filters) -> tuple[list[AlertORM], int]:
        return self.repo.search(**filters)

    def update(self, alert_id: str, update: AlertUpdate) -> AlertORM:
        alert = self.get(alert_id)
        if update.status is not None:
            alert.status = update.status.value
        if update.notes is not None:
            metadata = dict(alert.alert_metadata or {})
            notes = metadata.setdefault("notes", [])
            notes.append(update.notes)
            alert.alert_metadata = metadata
        self.db.commit()
        self.db.refresh(alert)
        return alert

    def severity_breakdown(self) -> dict[str, int]:
        return self.repo.stats_by_severity()
