"""Transparent, rule-based risk scoring.

The score is a simple weighted sum of clearly-documented factors - no opaque
machine-learning model is used. This keeps the scoring explainable to an
analyst reviewing an alert.

Score bands:
    Low       = 1-30
    Medium    = 31-60
    High      = 61-80
    Critical  = 81-100

Factors and weights:
    base_severity     : contributes 10 (info) - 50 (critical), the single
                         largest factor, reflecting the rule author's judgment.
    event_count        : +2 per matched event above the rule's threshold,
                          capped at +20 - captures how far over the threshold
                          the activity is.
    distinct_accounts  : +5 per distinct affected username beyond the first,
                          capped at +15 - spray/lateral-movement indicator.
    distinct_hosts      : +5 per distinct affected host beyond the first,
                          capped at +15 - lateral-movement / widespread impact.
    correlated          : +15 flat bonus if this alert is part of a
                          multi-stage correlated incident chain.

The final score is clamped to the 1-100 range.
"""

from __future__ import annotations

from siem.models.alert import AlertStatus  # noqa: F401  (re-exported for convenience)

_SEVERITY_BASE = {
    "info": 10,
    "low": 20,
    "medium": 35,
    "high": 50,
    "critical": 50,
}


def score_alert(
    *,
    base_severity: str,
    event_count: int,
    threshold: int,
    distinct_accounts: int = 1,
    distinct_hosts: int = 1,
    correlated: bool = False,
) -> int:
    """Compute a transparent 1-100 risk score for an alert."""
    score = _SEVERITY_BASE.get(base_severity.lower(), 20)

    over_threshold = max(0, event_count - max(threshold, 1))
    score += min(over_threshold * 2, 20)

    score += min(max(distinct_accounts - 1, 0) * 5, 15)
    score += min(max(distinct_hosts - 1, 0) * 5, 15)

    if correlated:
        score += 15

    return max(1, min(100, score))


def score_to_band(score: int) -> str:
    if score >= 81:
        return "critical"
    if score >= 61:
        return "high"
    if score >= 31:
        return "medium"
    return "low"
