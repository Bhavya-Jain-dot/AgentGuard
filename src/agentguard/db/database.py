"""SQLAlchemy engine and session factory."""

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from agentguard.core.config import Settings


class Base(DeclarativeBase):
    """Base for relational models."""


def make_engine(settings: Settings):
    """Create a local SQLite or configured relational engine."""
    kwargs: dict[str, object] = {"pool_pre_ping": True}
    if settings.database_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    return create_engine(settings.database_url, **kwargs)


def make_session_factory(engine):
    """Create a session factory for the engine."""
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db(request) -> Generator[Session, None, None]:
    """FastAPI dependency yielding a request-scoped session."""
    factory = request.app.state.session_factory
    session = factory()
    try:
        yield session
    finally:
        session.close()
