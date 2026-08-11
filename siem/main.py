"""FastAPI application entrypoint.

Run locally with:
    uvicorn siem.main:app --reload

Or via the CLI:
    python -m siem serve
"""

from __future__ import annotations

import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from siem.api.routes_alerts import router as alerts_router
from siem.api.routes_events import router as events_router
from siem.api.routes_health import router as health_router
from siem.api.routes_reports import router as reports_router
from siem.database.connection import create_all_tables, init_engine
from siem.services.report_service import ReportService
from siem.utils.config import get_config
from siem.utils.logging import configure_logging, get_logger

logger = get_logger(__name__)

TEMPLATES_DIR = Path(__file__).parent / "templates"


@asynccontextmanager
async def lifespan(app: FastAPI):
    config = get_config()
    configure_logging(level=config.logging.level, json_format=config.logging.json)
    init_engine(config.database.url, echo=config.database.echo)
    create_all_tables()
    logger.info("python-siem started (database=%s)", config.database.url.split("://")[0])
    yield
    logger.info("python-siem shutting down")


def create_app() -> FastAPI:
    config = get_config()
    app = FastAPI(
        title="python-siem",
        description="A lightweight, open-source SIEM for security monitoring and threat detection.",
        version="0.1.0",
        lifespan=lifespan,
    )

    limiter = Limiter(key_func=get_remote_address, default_limits=[])
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    @app.middleware("http")
    async def add_security_headers_and_request_id(request: Request, call_next):
        request_id = str(uuid.uuid4())
        start = time.time()
        response = await call_next(request)
        duration_ms = round((time.time() - start) * 1000, 2)

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"

        logger.info(
            "%s %s -> %s (%sms) request_id=%s",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            request_id,
        )
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        # Never leak internal details (stack traces, DB errors) to the client.
        logger.exception("Unhandled exception processing %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal error occurred. Check server logs for details."},
        )

    app.include_router(health_router)
    app.include_router(events_router)
    app.include_router(alerts_router)
    app.include_router(reports_router)

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    @app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
    def dashboard(request: Request):
        from siem.database.connection import get_session_factory

        session_factory = get_session_factory()
        db = session_factory()
        try:
            summary = ReportService(db).summary(hours=24)
        finally:
            db.close()
        return templates.TemplateResponse(
            request=request, name="dashboard.html", context={"summary": summary}
        )

    return app


app = create_app()
