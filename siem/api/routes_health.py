"""Health-check endpoints (unauthenticated, for load balancers / orchestrators)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from siem.api.deps import db_session

router = APIRouter(tags=["health"])


@router.get("/health")
def health(db: Session = Depends(db_session)) -> dict:
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "database": "ok" if db_ok else "unavailable"}
