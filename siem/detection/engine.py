"""Rule-based detection engine.

Evaluation strategy: this engine is *event-triggered* rather than continuously
polling. Each time a new event is stored, the engine checks which enabled
rules apply to that event's type, then queries recent matching events for the
rule's group-by key within its time window. This keeps the architecture
simple (no separate scheduler process required for correctness) while still
supporting threshold/window/distinct-value detection semantics.

Detection processing runs after the event is committed and is intentionally
lightweight per-event, so it does not meaningfully block API request latency
for the modest event volumes this project targets. For higher throughput,
this call can be moved to a background worker/queue without changing the
detection logic itself (see docs/architecture.md).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from siem.database.repository import AlertRepository, EventRepository
from siem.detection.severity import score_alert
from siem.models.event import EventORM
from siem.models.rule import DetectionRule
from siem.utils.logging import get_logger

logger = get_logger(__name__)


def _matches_match_fields(event: EventORM, rule: DetectionRule) -> bool:
    """Check simple field/value allow-list matching (e.g. suspicious process names,
    IOC values). Supports dotted paths into metadata, e.g. 'metadata.domain'."""
    if not rule.match_fields:
        return True
    for field_name, allowed_values in rule.match_fields.items():
        value = _resolve_field(event, field_name)
        if value is None:
            return False
        if not any(str(value).lower() == str(av).lower() for av in allowed_values):
            # Allow substring match for free-text fields like process command lines.
            if not any(str(av).lower() in str(value).lower() for av in allowed_values):
                return False
    return True


def _resolve_field(event: EventORM, field_name: str):
    if field_name.startswith("metadata."):
        key = field_name.split(".", 1)[1]
        return (event.event_metadata or {}).get(key)
    return getattr(event, field_name, None)


def _group_key(event: EventORM, group_by: list[str]) -> str:
    values = [str(_resolve_field(event, f) or "-") for f in group_by]
    return "|".join(values) if values else "-"


class DetectionEngine:
    """Evaluates detection rules against newly ingested events."""

    def __init__(self, rules: list[DetectionRule]):
        self.rules_by_event_type: dict[str, list[DetectionRule]] = {}
        self.all_rules = rules
        for rule in rules:
            if not rule.enabled:
                continue
            self.rules_by_event_type.setdefault(rule.event_type, []).append(rule)
            if rule.precondition:
                # Also index under the precondition's event type so it's evaluated
                # when the earlier-stage events occur, if needed by callers.
                self.rules_by_event_type.setdefault(rule.precondition.get("event_type", ""), [])

    def applicable_rules(self, event_type: str) -> list[DetectionRule]:
        specific = self.rules_by_event_type.get(event_type, [])
        wildcard = self.rules_by_event_type.get("any", [])
        return specific + wildcard

    def evaluate_event(self, db: Session, event: EventORM) -> list[str]:
        """Evaluate all applicable rules for a newly stored event.

        Returns a list of created/deduplicated alert_ids (may be empty).
        """
        alert_ids: list[str] = []
        event_repo = EventRepository(db)
        alert_repo = AlertRepository(db)

        for rule in self.applicable_rules(event.event_type):
            try:
                if not _matches_match_fields(event, rule):
                    continue

                since = event.timestamp - timedelta(seconds=rule.window_seconds)
                group_filters = {f: _resolve_field(event, f) for f in rule.group_by}
                group_filters = {k: v for k, v in group_filters.items() if v is not None}

                if rule.precondition:
                    matched, related = self._evaluate_precondition_rule(
                        db, event, rule, since, group_filters
                    )
                else:
                    related = event_repo.recent_by_group(
                        event_type=rule.event_type, group_filters=group_filters, since=since
                    )
                    matched = self._threshold_or_distinct_met(related, rule)

                if not matched:
                    continue

                group_key = _group_key(event, rule.group_by)
                dedup_since = event.timestamp - timedelta(
                    seconds=max(rule.window_seconds, 60)
                )
                existing = alert_repo.find_recent_duplicate(
                    rule_id=rule.id, group_key=group_key, since=dedup_since
                )
                if existing:
                    logger.info(
                        "Deduplicated alert for rule %s group %s (existing alert %s)",
                        rule.id,
                        group_key,
                        existing.alert_id,
                    )
                    continue

                distinct_accounts = len({e.username for e in related if e.username}) or 1
                distinct_hosts = len({e.hostname for e in related if e.hostname}) or 1
                risk_score = score_alert(
                    base_severity=rule.severity,
                    event_count=len(related) or 1,
                    threshold=rule.threshold,
                    distinct_accounts=distinct_accounts,
                    distinct_hosts=distinct_hosts,
                )

                alert = alert_repo.create(
                    alert_id=str(uuid.uuid4()),
                    rule_id=rule.id,
                    timestamp=event.timestamp,
                    severity=rule.severity,
                    title=rule.name,
                    description=rule.description
                    or f"Rule '{rule.name}' matched {len(related) or 1} event(s).",
                    source_ip=event.source_ip,
                    username=event.username,
                    hostname=event.hostname,
                    status="NEW",
                    risk_score=risk_score,
                    related_event_ids=[e.event_id for e in related] or [event.event_id],
                    alert_metadata={"group_key": group_key, "tags": rule.tags},
                )
                alert_ids.append(alert.alert_id)
                logger.info(
                    "Alert created: rule=%s severity=%s risk_score=%d group=%s",
                    rule.id,
                    rule.severity,
                    risk_score,
                    group_key,
                )
            except Exception:  # noqa: BLE001 - one bad rule must not block others
                logger.exception("Error evaluating rule %s", rule.id)
                continue

        return alert_ids

    @staticmethod
    def _threshold_or_distinct_met(related: list[EventORM], rule: DetectionRule) -> bool:
        if rule.distinct_field and rule.distinct_threshold:
            distinct_values = {
                str(_resolve_field(e, rule.distinct_field))
                for e in related
                if _resolve_field(e, rule.distinct_field) is not None
            }
            if len(distinct_values) < rule.distinct_threshold:
                return False
            return len(related) >= rule.threshold
        return len(related) >= rule.threshold

    @staticmethod
    def _evaluate_precondition_rule(
        db: Session,
        event: EventORM,
        rule: DetectionRule,
        since: datetime,
        group_filters: dict,
    ) -> tuple[bool, list[EventORM]]:
        """Handle rules with a 'precondition' (e.g. successful login shortly after
        several failures): checks whether enough precondition events occurred
        in the window before this triggering event."""
        event_repo = EventRepository(db)
        precondition = rule.precondition or {}
        pre_event_type = precondition.get("event_type")
        pre_threshold = int(precondition.get("threshold", 1))
        pre_window = int(precondition.get("window_seconds", rule.window_seconds))
        pre_since = max(since, event.timestamp - timedelta(seconds=pre_window))

        preceding = event_repo.recent_by_group(
            event_type=pre_event_type, group_filters=group_filters, since=pre_since
        )
        matched = len(preceding) >= pre_threshold
        related = preceding + [event]
        return matched, related


def build_engine(rules_path: str) -> DetectionEngine:
    from siem.detection.rules import load_rules_from_directory

    rules = load_rules_from_directory(rules_path)
    return DetectionEngine(rules)
