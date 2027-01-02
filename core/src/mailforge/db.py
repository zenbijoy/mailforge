"""Async SQLAlchemy database engine, session factory, and RLS context helpers.

PostgreSQL RLS model (ADR-013):
- The runtime connects as ``mailforge_login`` (LOGIN, NOINHERIT, member of
  ``mailforge_app`` and ``mailforge_system``, no direct table grants).
- Every transaction explicitly assumes one role with ``SET LOCAL ROLE``:
  ``mailforge_app`` + transaction-local ``app.user_id`` for tenant queries,
  or ``mailforge_system`` for the narrow bootstrap/admin/worker paths that
  legitimately run before (or across) tenant context: session/API-key
  lookup by token hash, register/login inserts, ingest recipient lookup,
  admin aggregates, background tasks.
- With no role assumed the login role has no table privileges at all, so a
  forgotten context fails closed instead of silently bypassing RLS.
- Context is recorded in ``session.info`` and re-applied by an
  ``after_begin`` event on every new transaction, so a mid-request
  ``commit()`` can never drop the tenant context for later queries on the
  same session (the old set-once behaviour lost ``SET LOCAL`` on commit).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID

from sqlalchemy import MetaData, event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Session
from sqlalchemy.pool import StaticPool

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

APP_ROLE = "mailforge_app"
SYSTEM_ROLE = "mailforge_system"
LOGIN_ROLE = "mailforge_login"

_CONTEXT_INFO_KEY = "mailforge_rls_context"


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


def _context_statements(context: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """SQL that establishes ``context`` inside the current transaction.

    Role names are module constants (never user input), so interpolating
    them into ``SET LOCAL ROLE`` is safe; the tenant id is a bind parameter.
    """
    if context.get("kind") == "tenant":
        return [
            (f"SET LOCAL ROLE {APP_ROLE}", {}),
            ("SELECT set_config('app.user_id', :uid, true)", {"uid": context["user_id"]}),
        ]
    return [
        (f"SET LOCAL ROLE {SYSTEM_ROLE}", {}),
        ("SELECT set_config('app.user_id', '', true)", {}),
    ]


def _is_postgres(session: AsyncSession) -> bool:
    return session.bind is not None and session.bind.dialect.name == "postgresql"


def _ensure_after_begin_hook(session: AsyncSession) -> None:
    """Re-apply the recorded RLS context at the start of every transaction."""
    sync_session: Session = session.sync_session
    if sync_session.info.get("_mailforge_rls_hook_installed"):
        return
    sync_session.info["_mailforge_rls_hook_installed"] = True

    @event.listens_for(sync_session, "after_begin")
    def _apply_context(sess: Session, _transaction: Any, connection: Any) -> None:
        context = sess.info.get(_CONTEXT_INFO_KEY)
        if not context or connection.dialect.name != "postgresql":
            return
        for sql, params in _context_statements(context):
            connection.execute(text(sql), params)


async def _set_context(session: AsyncSession, context: dict[str, Any]) -> None:
    session.info[_CONTEXT_INFO_KEY] = context
    _ensure_after_begin_hook(session)
    if not _is_postgres(session):
        return
    # Apply immediately too: a transaction may already be open (bootstrap
    # lookups ran under the previous context) and must switch now, not only
    # on the next transaction. Executing also autobegins a transaction when
    # none is open, in which case after_begin has already applied it and
    # re-applying the same statements is idempotent.
    for sql, params in _context_statements(context):
        # autoflush=False: pending ORM changes must not flush under the
        # previous role before the role switch statement runs.
        await session.execute(text(sql), params, execution_options={"autoflush": False})


async def set_tenant_context(session: AsyncSession, user_id: UUID) -> None:
    """Scope this session to one tenant: ``SET LOCAL ROLE mailforge_app``
    plus transaction-local ``app.user_id`` (re-applied per transaction)."""
    validated = str(UUID(str(user_id)))
    await _set_context(session, {"kind": "tenant", "user_id": validated})


async def set_system_context(session: AsyncSession) -> None:
    """Scope this session to the system role for bootstrap/admin/worker work.

    Only for paths that cannot run under a single tenant: auth lookups by
    token/key hash before the user is known, register/login, ingest
    recipient lookup, admin cross-tenant aggregates, background tasks.
    Application code on these paths must still filter by user_id wherever
    a tenant is known; RLS is the second line of defence, not the first.
    """
    await _set_context(session, {"kind": "system"})


def current_context(session: AsyncSession) -> dict[str, Any] | None:
    """Return the recorded RLS context for this session (tests/diagnostics)."""
    context = session.info.get(_CONTEXT_INFO_KEY)
    return dict(context) if isinstance(context, dict) else None


@asynccontextmanager
async def tenant_session(
    session_factory: async_sessionmaker[AsyncSession],
    user_id: UUID,
) -> AsyncIterator[AsyncSession]:
    """Open a DB transaction scoped to ``user_id`` via transaction-local RLS."""
    async with session_factory() as session:
        async with session.begin():
            await set_tenant_context(session, user_id)
            yield session


@asynccontextmanager
async def system_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Open a DB transaction under the system role (bootstrap/worker work)."""
    async with session_factory() as session:
        async with session.begin():
            await set_system_context(session)
            yield session
