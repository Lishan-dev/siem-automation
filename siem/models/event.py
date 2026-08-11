"""Normalized security event model.

All events ingested by the SIEM (regardless of original source/format) are
normalized into this common schema before storage. Timestamps are always
stored and handled internally as timezone-aware UTC.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import JSON, DateTime, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from siem.database.connection import Base


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventType(StrEnum):
    AUTH_SUCCESS = "authentication_success"
    AUTH_FAILURE = "authentication_failure"
    PRIVILEGE_CHANGE = "privilege_change"
    NETWORK_CONNECTION = "network_connection"
    PROCESS_EXECUTION = "process_execution"
    FILE_ACCESS = "file_access"
    SYSTEM = "system"
    APPLICATION = "application"
    OTHER = "other"


def utcnow() -> datetime:
    return datetime.now(UTC)


class EventORM(Base):
    """SQLAlchemy model for normalized security events."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source: Mapped[str] = mapped_column(String(255))
    source_type: Mapped[str] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True, default=Severity.INFO.value)
    username: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    message: Mapped[str] = mapped_column(String(4000), default="")
    raw_log: Mapped[str | None] = mapped_column(String(8000), nullable=True)
    event_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        Index("ix_events_type_time", "event_type", "timestamp"),
        Index("ix_events_srcip_time", "source_ip", "timestamp"),
        Index("ix_events_user_time", "username", "timestamp"),
    )


class EventIn(BaseModel):
    """Schema for events submitted to the ingestion API. Unknown fields go into metadata."""

    model_config = {"extra": "forbid"}

    event_id: str | None = Field(default=None, max_length=64)
    timestamp: datetime | None = None
    source: str = Field(..., max_length=255)
    source_type: str = Field(..., max_length=64)
    event_type: EventType
    severity: Severity = Severity.INFO
    username: str | None = Field(default=None, max_length=255)
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    hostname: str | None = Field(default=None, max_length=255)
    process_name: str | None = Field(default=None, max_length=255)
    action: str | None = Field(default=None, max_length=255)
    status: str | None = Field(default=None, max_length=64)
    message: str = Field(default="", max_length=4000)
    raw_log: str | None = Field(default=None, max_length=8000)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def ensure_utc(cls, v: datetime | None) -> datetime:
        if v is None:
            return utcnow()
        if v.tzinfo is None:
            return v.replace(tzinfo=UTC)
        return v.astimezone(UTC)

    def to_orm_kwargs(self) -> dict[str, Any]:
        data = self.model_dump(exclude={"metadata"})
        data["event_id"] = self.event_id or str(uuid.uuid4())
        data["event_type"] = self.event_type.value
        data["severity"] = self.severity.value
        data["event_metadata"] = self.metadata
        return data


class EventOut(BaseModel):
    """Schema for events returned by the API."""

    model_config = {"from_attributes": True}

    event_id: str
    timestamp: datetime
    source: str
    source_type: str
    event_type: str
    severity: str
    username: str | None
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    hostname: str | None
    process_name: str | None
    action: str | None
    status: str | None
    message: str
    raw_log: str | None
    metadata: dict[str, Any] = Field(alias="event_metadata")
    ingested_at: datetime
