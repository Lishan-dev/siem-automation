"""Detection rule model.

Detection rule *definitions* live in YAML files under ./rules (see
siem/detection/rules.py for the loader). This module defines the DB-tracked
representation used to record rule metadata and match statistics, plus the
Pydantic schema used to validate rule YAML.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Boolean, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from siem.database.connection import Base
from siem.models.event import utcnow

VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


class RuleORM(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    match_count: Mapped[int] = mapped_column(Integer, default=0)
    alert_count: Mapped[int] = mapped_column(Integer, default=0)
    last_matched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class DetectionRule(BaseModel):
    """Validated in-memory representation of a detection rule loaded from YAML."""

    model_config = {"extra": "forbid"}

    id: str
    name: str
    description: str = ""
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    event_type: str
    enabled: bool = True
    threshold: int = 1
    window_seconds: int = 300
    group_by: list[str] = Field(default_factory=list)
    distinct_field: str | None = None
    distinct_threshold: int | None = None
    match_fields: dict[str, list[str]] = Field(default_factory=dict)
    precondition: dict[str, Any] | None = None
    tags: list[str] = Field(default_factory=list)

    @field_validator("threshold", "window_seconds")
    @classmethod
    def positive(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("must be a positive integer")
        return v
