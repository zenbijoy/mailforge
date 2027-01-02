"""FastAPI dependencies, session-store abstraction, and CSRF protection."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mailforge.config import Settings, get_settings
from mailforge.db import set_system_context, set_tenant_context
from mailforge.errors import ProblemError
from mailforge.models import User, UserSession
from mailforge.security import constant_time_equals, sha256_hex


class SessionCache(Protocol):
    """Abstraction allowing Redis-backed session acceleration alongside DB truth."""

    async def get(self, token_hash: str) -> str | None: ...
    async def set(self, token_hash: str, session_id: str, ttl_seconds: int) -> None: ...
    async def delete(self, token_hash: str) -> None: ...


class NullSessionCache:
    """No-op cache when Redis is not configured (DB remains single source of truth)."""

    async def get(self, token_hash: str) -> str | None:
        return None

    async def set(self, token_hash: str, session_id: str, ttl_seconds: int) -> None:
        return None

    async def delete(self, token_hash: str) -> None:
        return None


class RedisSessionCache:
    """Optional Redis session index (never stores secrets, only hashed keys -> session ID)."""

    def __init__(self, redis_client: object) -> None:
        self._redis = redis_client

    async def get(self, token_hash: str) -> str | None:
        val = await self._redis.get(f"mf:sess:{token_hash}")  # type: ignore[attr-defined]
        return val.decode("utf-8") if isinstance(val, bytes) else val

    async def set(self, token_hash: str, session_id: str, ttl_seconds: int) -> None:
        await self._redis.set(f"mf:sess:{token_hash}", session_id, ex=ttl_seconds)  # type: ignore[attr-defined]

    async def delete(self, token_hash: str) -> None:
        await self._redis.delete(f"mf:sess:{token_hash}")  # type: ignore[attr-defined]


@dataclass(slots=True)
class AuthenticatedSession:
    user: User
    session: UserSession


def get_app_settings(request: Request) -> Settings:
    return getattr(request.app.state, "settings", None) or get_settings()


def get_session_factory(request: Request) -> async_sessionmaker[AsyncSession]:
    return request.app.state.session_factory


def get_session_cache(request: Request) -> SessionCache:
    return getattr(request.app.state, "session_cache", NullSessionCache())


async def get_db_session(request: Request) -> AsyncSession:
    factory = get_session_factory(request)
    async with factory() as session:
        # Default to the system role: auth bootstrap (register/login,
        # session/API-key lookup by hash) and ingest recipient lookup run
        # before any tenant is known and cannot use tenant context.
        # get_principal/get_current_session switch the session to the
        # tenant role before any tenant handler body runs, and
        # require_admin switches back to system for cross-tenant work.
        # On PostgreSQL a session with no role assumed can read nothing,
        # so this default is explicit rather than a silent bypass.
        await set_system_context(session)
        yield session  # type: ignore[misc]


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


async def get_current_session(
    request: Request,
    settings: Settings = Depends(get_app_settings),
    db: AsyncSession = Depends(get_db_session),
) -> AuthenticatedSession:
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise ProblemError(
            status=401,
            title="Unauthorized",
            detail="Authentication required.",
            error_type="https://mailforge.dev/problems/unauthorized",
        )

    # Bootstrap lookup by token hash runs under the system role; the
    # session switches to the tenant role below once the user is known.
    await set_system_context(db)
    token_hash = sha256_hex(raw_token)
    user_session = (
        await db.execute(select(UserSession).where(UserSession.token_hash == token_hash))
    ).scalar_one_or_none()

    now = datetime.now(UTC)
    if (
        user_session is None
        or user_session.revoked_at is not None
        or _ensure_utc(user_session.expires_at) <= now
    ):
        raise ProblemError(
            status=401,
            title="Unauthorized",
            detail="Session invalid or expired.",
            error_type="https://mailforge.dev/problems/unauthorized",
        )

    user = (
        await db.execute(select(User).where(User.id == user_session.user_id))
    ).scalar_one_or_none()
    if user is None or not user.is_active:
        raise ProblemError(
            status=401,
            title="Unauthorized",
            detail="Authentication required.",
            error_type="https://mailforge.dev/problems/unauthorized",
        )

    # Double-submit / session-bound CSRF check on all mutating cookie requests.
    if request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        csrf_header = request.headers.get(settings.csrf_header_name, "")
        csrf_cookie = request.cookies.get(settings.csrf_cookie_name, "")
        if (
            not csrf_header
            or not csrf_cookie
            or not constant_time_equals(csrf_header, csrf_cookie)
            or not constant_time_equals(sha256_hex(csrf_header), user_session.csrf_token)
        ):
            raise ProblemError(
                status=403,
                title="CSRF Verification Failed",
                detail="Missing or invalid CSRF token.",
                error_type="https://mailforge.dev/problems/csrf-failed",
            )

    await set_tenant_context(db, user.id)
    return AuthenticatedSession(user=user, session=user_session)


async def get_current_user_id(
    auth: AuthenticatedSession = Depends(get_current_session),
) -> UUID:
    return auth.user.id
