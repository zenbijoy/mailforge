"""Async SQLAlchemy database engine, session factory, and RLS transaction helper."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy import MetaData, event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import StaticPool

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def build_engine(database_url: str, *, echo: bool = False) -> AsyncEngine:
    """Build an async SQLAlchemy engine for PostgreSQL or SQLite (tests)."""
    is_sqlite = database_url.startswith("sqlite")
    kwargs: dict[str, object] = {"echo": echo, "future": True}
    if is_sqlite and ":memory:" in database_url:
        kwargs["poolclass"] = StaticPool
        kwargs["connect_args"] = {"check_same_thread": False}
    elif not is_sqlite:
        kwargs["pool_pre_ping"] = True
    engine = create_async_engine(database_url, **kwargs)

    if is_sqlite:

        @event.listens_for(engine.sync_engine, "connect")
        def _enable_sqlite_fks(dbapi_conn: object, _record: object) -> None:
            cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def set_tenant_context(session: AsyncSession, user_id: UUID) -> None:
    """Set transaction-local app.user_id on PostgreSQL for FORCE ROW LEVEL SECURITY.

    Uses PostgreSQL's ``set_config(..., is_local => true)`` (equivalent to
    ``SET LOCAL app.user_id = ...``) with a validated UUID bind parameter so
    pooled connections can never leak tenant context across transactions.
    """
    validated = str(UUID(str(user_id)))
    dialect_name = session.bind.dialect.name if session.bind is not None else ""
    if dialect_name == "postgresql":
        await session.execute(
            text("SELECT set_config('app.user_id', :uid, true)"),
            {"uid": validated},
        )


@asynccontextmanager
async def tenant_session(
    session_factory: async_sessionmaker[AsyncSession],
    user_id: UUID,
) -> AsyncIterator[AsyncSession]:
    """Open a DB transaction scoped to ``user_id`` via transaction-local RLS GUC."""
    async with session_factory() as session:
        async with session.begin():
            await set_tenant_context(session, user_id)
            yield session
