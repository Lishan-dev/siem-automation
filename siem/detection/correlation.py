"""Event correlation engine.

Looks for multi-stage attack patterns across *alerts already produced by the
detection engine* (rather than re-scanning raw events), for example:

    brute-force alert -> suspicious-login alert -> privilege-escalation alert

occurring for the same username/hostname within a configurable time window.
When such a chain is found, a single high-severity correlated alert is
created summarizing the incident, and the underlying alerts are referenced
via related_events so analysts can pivot to the full chain. Correlation never
creates a second correlated alert for the same chain (deduplicated by the
sorted set of underlying alert_ids).
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from siem.database.repository import AlertRepository
from siem.detection.severity import score_alert
from siem.models.alert import AlertORM
from siem.utils.logging import get_logger

logger = get_logger(__name__)

# Attack-chain stages, defined by rule_id, in the order they're expected to occur.
DEFAULT_CHAIN = ["AUTH-BRUTE-001", "AUTH-SUSPICIOUS-001", "PRIV-ESC-001"]


class CorrelationEngine:
    def __init__(self, window_seconds: int = 900, chain: list[str] | None = None):
        self.window_seconds = window_seconds
        self.chain = chain or DEFAULT_CHAIN

    def evaluate(self, db: Session, new_alert: AlertORM) -> str | None:
        """Check whether `new_alert` completes a known multi-stage chain for the
        same username/hostname. Returns the correlated alert_id if one was
        created, else None."""
        if new_alert.rule_id not in self.chain:
            return None
        # Only fire correlation once the *final* stage of the chain has occurred.
        if new_alert.rule_id != self.chain[-1]:
            return None

        anchor = new_alert.username or new_alert.hostname
        if not anchor:
            return None

        since = new_alert.timestamp - timedelta(seconds=self.window_seconds)
        stmt = select(AlertORM).where(
            AlertORM.rule_id.in_(self.chain),
            AlertORM.timestamp >= since,
            AlertORM.timestamp <= new_alert.timestamp,
        )
        candidates = list(db.execute(stmt).scalars().all())
        chain_alerts = [
            a for a in candidates if (a.username or a.hostname) == anchor
        ]

        found_stage_ids = {a.rule_id for a in chain_alerts}
        if not set(self.chain).issubset(found_stage_ids):
            return None

        underlying_ids = sorted({a.alert_id for a in chain_alerts})
        signature = "|".join(underlying_ids)

        alert_repo = AlertRepository(db)
        # Deduplicate: don't create a second correlated alert for the same chain.
        existing = alert_repo.find_recent_duplicate(
            rule_id="CORRELATED-INCIDENT", group_key=signature, since=since
        )
        if existing:
            return None

        related_events: list[str] = []
        for a in chain_alerts:
            related_events.extend(a.related_event_ids)

        risk_score = score_alert(
            base_severity="critical",
            event_count=len(related_events) or 1,
            threshold=1,
            distinct_accounts=1,
            distinct_hosts=len({a.hostname for a in chain_alerts if a.hostname}) or 1,
            correlated=True,
        )

        correlated = alert_repo.create(
            alert_id=str(uuid.uuid4()),
            rule_id="CORRELATED-INCIDENT",
            timestamp=new_alert.timestamp,
            severity="critical",
            title=f"Correlated multi-stage incident involving {anchor}",
            description=(
                "Multiple related detections were observed in sequence for "
                f"'{anchor}': " + " -> ".join(self.chain) + ". This may indicate a "
                "successful compromise culminating in privilege escalation."
            ),
            source_ip=new_alert.source_ip,
            username=new_alert.username,
            hostname=new_alert.hostname,
            status="NEW",
            risk_score=risk_score,
            related_event_ids=sorted(set(related_events)),
            alert_metadata={"group_key": signature, "chain_alert_ids": underlying_ids},
        )
        logger.info(
            "Correlated incident alert created for %s from chain alerts %s",
            anchor,
            underlying_ids,
        )
        return correlated.alert_id
