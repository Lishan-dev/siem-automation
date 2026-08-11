"""Event ingestion and investigation/search API routes."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from siem.api.deps import db_session, require_api_key
from siem.detection.correlation import CorrelationEngine
from siem.detection.engine import DetectionEngine
from siem.models.event import EventIn, EventOut
from siem.services.event_service import EventService
from siem.utils.config import get_config
from siem.utils.logging import get_logger

logger = get_logger(__name__)
router = APIRouter(prefix="/api/v1/events", tags=["events"])

_engine_cache: dict[str, DetectionEngine] = {}


def get_detection_engine() -> DetectionEngine:
    """Lazily build and cache the detection engine from the configured rules dir."""
    config = get_config()
    cache_key = config.detection.rules_path
    if cache_key not in _engine_cache:
        from siem.detection.engine import build_engine

        _engine_cache[cache_key] = build_engine(config.detection.rules_path)
    return _engine_cache[cache_key]


def get_correlation_engine() -> CorrelationEngine:
    config = get_config()
    return CorrelationEngine(window_seconds=config.correlation.window_seconds)


@router.post("", status_code=status.HTTP_201_CREATED)
def ingest_event(
    event_in: EventIn,
    db: Session = Depends(db_session),
    _api_key: str = Depends(require_api_key),
) -> dict:
    """Ingest a single normalized security event. Triggers detection immediately."""
    config = get_config()
    detection_engine = get_detection_engine() if config.detection.enabled else None
    correlation_engine = get_correlation_engine() if config.correlation.enabled else None

    service = EventService(db, detection_engine=detection_engine, correlation_engine=correlation_engine)
    result = service.ingest(event_in)

    if result.duplicate:
        return {"status": "duplicate", "event_id": event_in.event_id}

    return {
        "status": "accepted",
        "event_id": result.event.event_id if result.event else None,
        "alerts_generated": result.alert_ids,
    }


@router.get("", response_model=list[EventOut])
def search_events(
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    event_type: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    destination_ip: str | None = Query(default=None),
    username: str | None = Query(default=None),
    hostname: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_session),
    _api_key: str = Depends(require_api_key),
) -> list[EventOut]:
    """Search normalized events with pagination. All filters are optional and
    combine with AND semantics."""
    service = EventService(db)
    events, _total = service.search(
        start_time=start_time,
        end_time=end_time,
        event_type=event_type,
        source_ip=source_ip,
        destination_ip=destination_ip,
        username=username,
        hostname=hostname,
        severity=severity,
        source_type=source_type,
        limit=limit,
        offset=offset,
    )
    return [EventOut.model_validate(e) for e in events]


@router.get("/{event_id}", response_model=EventOut)
def get_event(
    event_id: str,
    db: Session = Depends(db_session),
    _api_key: str = Depends(require_api_key),
) -> EventOut:
    from siem.database.repository import EventRepository

    event = EventRepository(db).get_by_event_id(event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return EventOut.model_validate(event)
