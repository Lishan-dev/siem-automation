"""Alert investigation API routes."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from siem.api.deps import db_session, require_api_key
from siem.models.alert import AlertOut, AlertUpdate
from siem.services.alert_service import AlertNotFoundError, AlertService

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertOut])
def list_alerts(
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    username: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(db_session),
    _api_key: str = Depends(require_api_key),
) -> list[AlertOut]:
    """List/filter alerts. Supports filtering by severity, status, time range,
    source IP, username, and rule ID, with pagination."""
    service = AlertService(db)
    alerts, _total = service.search(
        severity=severity,
        status=status_filter,
        start_time=start_time,
        end_time=end_time,
        source_ip=source_ip,
        username=username,
        rule_id=rule_id,
        limit=limit,
        offset=offset,
    )
    return [AlertOut.model_validate(a) for a in alerts]


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(
    alert_id: str,
    db: Session = Depends(db_session),
    _api_key: str = Depends(require_api_key),
) -> AlertOut:
    service = AlertService(db)
    try:
        alert = service.get(alert_id)
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return AlertOut.model_validate(alert)


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: str,
    update: AlertUpdate,
    db: Session = Depends(db_session),
    _api_key: str = Depends(require_api_key),
) -> AlertOut:
    """Update alert status (NEW/ACKNOWLEDGED/INVESTIGATING/RESOLVED/FALSE_POSITIVE)
    and/or append an investigation note."""
    service = AlertService(db)
    try:
        alert = service.update(alert_id, update)
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return AlertOut.model_validate(alert)
