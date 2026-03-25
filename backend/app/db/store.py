"""
Database initialization and session management for CRIBEyes.

Provides:
- init_db()        — create async engine + session factory (call once at startup)
- create_tables()  — DDL: create all tables if they don't exist
- get_session()    — async context manager yielding an AsyncSession
- Batch insert helpers for each model
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, Sequence

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.app.db.models import (
    AnomalyWindow,
    Base,
    Event,
    Incident,
    Playbook,
)

logger = logging.getLogger(__name__)

# Module-level singletons — populated by init_db()
_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


# ---------------------------------------------------------------------------
# Initialization
# ---------------------------------------------------------------------------

def init_db(url: str) -> None:
    """
    Create the async engine and session factory.

    Must be called before any DB operation (typically in FastAPI lifespan).

    Args:
        url: SQLAlchemy async URL, e.g.
             ``"sqlite+aiosqlite:///./cribeyes.db"``
    """
    global _engine, _session_factory

    logger.info("Initializing database engine: %s", url)

    _engine = create_async_engine(
        url,
        echo=False,
        # SQLite-specific: allow the same connection to be used across threads
        # (needed for aiosqlite under some event-loop configurations)
        connect_args={"check_same_thread": False} if "sqlite" in url else {},
    )

    _session_factory = async_sessionmaker(
        bind=_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
        autocommit=False,
    )

    logger.info("Database engine initialized.")


async def create_tables() -> None:
    """
    Run DDL to create all tables that don't already exist.

    Requires ``init_db()`` to have been called first.
    """
    if _engine is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")

    logger.info("Creating database tables (if not exist)…")
    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("Database tables ready.")


async def reset_all_tables() -> None:
    """Drop and recreate all tables.  PoC convenience for clean pipeline runs."""
    if _engine is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")

    logger.info("Resetting database (drop + recreate all tables)…")
    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    logger.info("Database reset complete.")


# ---------------------------------------------------------------------------
# Session management
# ---------------------------------------------------------------------------

@asynccontextmanager
async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """
    Async context manager that yields a transactional ``AsyncSession``.

    Usage::

        async with get_session() as session:
            session.add(some_model)
            await session.commit()

    Rolls back automatically on exception.
    """
    if _session_factory is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")

    async with _session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


# ---------------------------------------------------------------------------
# Batch insert helpers
# ---------------------------------------------------------------------------

async def batch_insert_events(events: Sequence[dict[str, Any]]) -> int:
    """
    Insert a batch of event dicts into the ``events`` table.

    Each dict key must match an ``Event`` column name.

    Returns:
        Number of rows inserted.
    """
    if not events:
        return 0

    async with get_session() as session:
        objs = [Event(**row) for row in events]
        session.add_all(objs)

    logger.debug("Inserted %d event(s).", len(events))
    return len(events)


async def batch_insert_anomaly_windows(windows: Sequence[dict[str, Any]]) -> int:
    """
    Insert a batch of anomaly window dicts into the ``anomaly_windows`` table.

    Returns:
        Number of rows inserted.
    """
    if not windows:
        return 0

    async with get_session() as session:
        objs = [AnomalyWindow(**row) for row in windows]
        session.add_all(objs)

    logger.debug("Inserted %d anomaly window(s).", len(windows))
    return len(windows)


async def batch_insert_incidents(incidents: Sequence[dict[str, Any]]) -> list[Incident]:
    """
    Insert a batch of incident dicts into the ``incidents`` table.

    Returns:
        List of created Incident ORM objects (with populated IDs).
    """
    if not incidents:
        return []

    async with get_session() as session:
        objs = [Incident(**row) for row in incidents]
        session.add_all(objs)
        await session.flush()  # populate server-side defaults (e.g. incident_id)

    logger.debug("Inserted %d incident(s).", len(objs))
    return objs


async def upsert_playbook(playbook_data: dict[str, Any]) -> Playbook:
    """
    Insert a new ``Playbook`` record (each revision is a separate row).

    Returns:
        The persisted ``Playbook`` ORM object.
    """
    async with get_session() as session:
        obj = Playbook(**playbook_data)
        session.add(obj)
        await session.flush()  # populate server-side defaults before return
        await session.refresh(obj)

    logger.debug(
        "Inserted playbook %r for incident %r (revision %d).",
        obj.playbook_id,
        obj.incident_id,
        obj.revision,
    )
    return obj
