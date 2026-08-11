"""Shared FastAPI dependencies: database sessions and API-key authentication.

Authentication is a simple static API-key scheme (X-API-Key header) suitable
for a self-hosted tool. Keys are configured via the SIEM_API_KEYS environment
variable and are never logged. This is deliberately simple rather than a full
OAuth/identity-provider integration, which is out of scope for this project.
"""

from __future__ import annotations

import hmac
from collections.abc import Generator

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from siem.database.connection import get_db
from siem.utils.config import AppConfig, get_config


def db_session() -> Generator[Session, None, None]:
    yield from get_db()


def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    config: AppConfig = Depends(get_config),
) -> str:
    """Validate the X-API-Key header against configured keys.

    Uses constant-time comparison to avoid timing side-channels. If
    api.require_auth is False (e.g. for local development), authentication is
    skipped - this should never be disabled in a production deployment.
    """
    if not config.api.require_auth:
        return "anonymous"

    if not config.api.api_keys:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is required but no API keys are configured on the server.",
        )

    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header.",
        )

    for valid_key in config.api.api_keys:
        if hmac.compare_digest(x_api_key, valid_key):
            return valid_key

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key.")
