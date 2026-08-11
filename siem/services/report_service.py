"""Reporting service: aggregate statistics for the dashboard and periodic reports."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from siem.models.alert import AlertORM
from siem.models.event import EventORM


class ReportService:
    def __init__(self, db: Session):
        self.db = db

    def summary(self, *, hours: int = 24) -> dict:
        since = datetime.now(UTC) - timedelta(hours=hours)

        events = list(
            self.db.execute(select(EventORM).where(EventORM.timestamp >= since)).scalars().all()
        )
        alerts = list(
            self.db.execute(select(AlertORM).where(AlertORM.timestamp >= since)).scalars().all()
        )

        events_per_hour: Counter[str] = Counter()
        for e in events:
            bucket = e.timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H:00")
            events_per_hour[bucket] += 1

        alerts_by_severity: Counter[str] = Counter(a.severity for a in alerts)
        top_source_ips: Counter[str] = Counter(e.source_ip for e in events if e.source_ip)
        top_usernames: Counter[str] = Counter(e.username for e in events if e.username)
        top_event_types: Counter[str] = Counter(e.event_type for e in events)
        rule_counts: Counter[str] = Counter(a.rule_id for a in alerts)

        recent_alerts = sorted(alerts, key=lambda a: a.timestamp, reverse=True)[:10]

        return {
            "window_hours": hours,
            "total_events": len(events),
            "total_alerts": len(alerts),
            "events_per_hour": dict(sorted(events_per_hour.items())),
            "alerts_by_severity": dict(alerts_by_severity),
            "top_source_ips": top_source_ips.most_common(10),
            "top_usernames": top_usernames.most_common(10),
            "top_event_types": top_event_types.most_common(10),
            "rule_match_counts": rule_counts.most_common(10),
            "recent_alerts": [
                {
                    "alert_id": a.alert_id,
                    "rule_id": a.rule_id,
                    "severity": a.severity,
                    "title": a.title,
                    "status": a.status,
                    "risk_score": a.risk_score,
                    "timestamp": a.timestamp.isoformat(),
                }
                for a in recent_alerts
            ],
        }
