"""Database connection and session management.

Defaults to a local SQLite file for easy zero-config deployment. Set
SIEM_DATABASE_URL (or database.url in config.yaml) to a PostgreSQL DSN such as
``postgresql+psycopg2://user:pass@host:5432/siem`` for production use.
"""

from __future__ import annotations

import os
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    """Shared declarative base for all ORM models."""


_engine = None
_SessionLocal: sessionmaker | None = None


def _make_engine(database_url: str, echo: bool = False):
    connect_args = {}
    if database_url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
        # Ensure the parent directory for file-based SQLite DBs exists.
        if ":///" in database_url and database_url != "sqlite:///:memory:":
            db_path = database_url.split(":///", 1)[1]
            if db_path and db_path != ":memory:":
                Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    return create_engine(database_url, echo=echo, connect_args=connect_args, future=True)


def init_engine(database_url: str | None = None, echo: bool = False):
    """Initialize (or re-initialize, e.g. for tests) the global engine/session factory."""
    global _engine, _SessionLocal
    url = database_url or os.environ.get("SIEM_DATABASE_URL", "sqlite:///./data/siem.db")
    _engine = _make_engine(url, echo=echo)
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, autocommit=False, future=True)
    return _engine


def get_engine():
    if _engine is None:
        init_engine()
    return _engine


def create_all_tables() -> None:
    """Create all tables that don't yet exist. Safe to call on every startup."""
    # Import models so they register on Base.metadata before create_all.
    from siem.models import alert as _alert  # noqa: F401
    from siem.models import event as _event  # noqa: F401
    from siem.models import rule as _rule  # noqa: F401

    Base.metadata.create_all(bind=get_engine())


def get_session_factory() -> sessionmaker:
    if _SessionLocal is None:
        init_engine()
    assert _SessionLocal is not None
    return _SessionLocal


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a request-scoped database session."""
    session_factory = get_session_factory()
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def session_scope() -> Generator[Session, None, None]:
    """Context manager for use outside of FastAPI request handling (CLI, background jobs)."""
    session_factory = get_session_factory()
    db = session_factory()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
