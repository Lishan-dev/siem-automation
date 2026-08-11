"""Dashboard summary/reporting endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from siem.api.deps import db_session, require_api_key
from siem.services.report_service import ReportService

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


@router.get("/summary")
def summary(
    hours: int = Query(default=24, ge=1, le=24 * 30),
    db: Session = Depends(db_session),
    _api_key: str = Depends(require_api_key),
) -> dict:
    """Dashboard summary statistics: event/alert volume, top offenders, etc."""
    return ReportService(db).summary(hours=hours)
