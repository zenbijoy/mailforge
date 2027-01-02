"""FastAPI application factory with security headers, security.txt, health & hooks."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from sqlalchemy import text

from mailforge.api_v1 import _load_kill_switches, api_v1_router, ingest_router
from mailforge.audit import configure_logging
from mailforge.auth import router as auth_router
from mailforge.config import Settings, get_settings
from mailforge.db import build_engine, build_session_factory, set_system_context
from mailforge.deps import NullSessionCache
from mailforge.errors import problem_response, register_exception_handlers
from mailforge.events import EventBus
from mailforge.rate_limit import RateLimiter
from mailforge.schemas import HealthResponse
from mailforge.security import sha256_hex
from mailforge.system_email import UnconfiguredTransport, build_transport

# Per-principal (or per-IP when anonymous) API ceiling. Auth endpoints
# enforce much stricter per-action limits in the auth router itself.
API_RATE_LIMIT = 600
API_RATE_WINDOW_SECONDS = 60.0


def create_app(
    settings: Settings | None = None,
    *,
    extra_routers: list[APIRouter] | None = None,
) -> FastAPI:
    """Create a configured MailForge Core FastAPI instance.

    Wave 2 routers (``ingest``, ``api_v1``) can be mounted cleanly via
    ``extra_routers`` or ``app.include_router(...)``.
    """
    cfg = settings or get_settings()
    configure_logging()

    engine = build_engine(cfg.database_url, echo=cfg.debug)
    session_factory = build_session_factory(engine)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        # Mirror DB kill switches into app.state for the synchronous
        # auth.register check; the DB row remains the source of truth and
        # every api_v1 load/save refreshes the mirror.
        try:
            async with session_factory() as db:
                await set_system_context(db)
                switches = await _load_kill_switches(db)
                _app.state.kill_switches = switches
        except Exception as exc:  # tables may not exist yet in dev/test
            _app.state.kill_switches_load_error = type(exc).__name__
        try:
            yield
        finally:
            await engine.dispose()

    app = FastAPI(
        title=cfg.app_name,
        version="0.1.0",
        docs_url="/docs" if cfg.app_env in {"dev", "test"} else None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.session_cache = NullSessionCache()
    app.state.rate_limiter = RateLimiter()
    app.state.system_email_transport = build_transport(cfg)
    app.state.system_email_tasks = set()
    if isinstance(app.state.system_email_transport, UnconfiguredTransport) and (
        cfg.app_env in {"staging", "prod"}
    ):
        # Fail-closed is safe but onboarding-blocking: say so at startup,
        # not only when the first user tries to register.
        import logging

        logging.getLogger("mailforge.system_email").error(
            "system email is not configured; verification/password-reset "
            "mail will NOT be sent (set MF_BREVO_API_KEY and "
            "MF_SYSTEM_EMAIL_FROM, see ADR-006)"
        )
    app.state.event_bus = EventBus()

    register_exception_handlers(app)

    if cfg.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.allowed_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=[
                "Content-Type",
                cfg.csrf_header_name,
                "Idempotency-Key",
                "Authorization",
                "X-Api-Key",
            ],
        )

    @app.middleware("http")
    async def _rate_limit(request: Request, call_next: object) -> Response:
        # Real enforcement behind the X-RateLimit-* headers (previously
        # static decoration). In-process counters: see rate_limit.py.
        if not request.url.path.startswith("/api/v1/"):
            return await call_next(request)  # type: ignore[misc]
        identity = (
            request.cookies.get(cfg.session_cookie_name)
            or request.headers.get("x-api-key")
            or request.headers.get("authorization")
            or ""
        )
        client_ip = request.client.host if request.client else "unknown"
        key = f"api:{client_ip}:{sha256_hex(identity)[:16] if identity else 'anon'}"
        decision = app.state.rate_limiter.check(
            key, limit=API_RATE_LIMIT, window_seconds=API_RATE_WINDOW_SECONDS
        )
        headers = {
            "X-RateLimit-Limit": str(decision.limit),
            "X-RateLimit-Remaining": str(decision.remaining),
            "X-RateLimit-Reset": str(int(decision.reset_at)),
        }
        if not decision.allowed:
            return problem_response(
                status=429,
                title="Too Many Requests",
                detail="Rate limit exceeded. Try again later.",
                error_type="https://mailforge.dev/problems/rate-limited",
                instance=request.url.path,
                headers={**headers, "Retry-After": str(decision.retry_after)},
            )
        response: Response = await call_next(request)  # type: ignore[misc]
        # A stricter per-action auth limit may already have set these
        # (e.g. its 429); keep the more specific values.
        if "x-ratelimit-limit" not in response.headers:
            for name, value in headers.items():
                response.headers[name] = value
        return response

    @app.middleware("http")
    async def _security_headers(request: Request, call_next: object) -> Response:
        response: Response = await call_next(request)  # type: ignore[misc]
        response.headers["Strict-Transport-Security"] = (
            "max-age=63072000; includeSubDomains; preload"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        return response

    @app.get("/healthz", response_model=HealthResponse, tags=["ops"])
    async def healthz() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.get("/readyz", response_model=HealthResponse, tags=["ops"])
    async def readyz() -> HealthResponse:
        async with session_factory() as session:
            await session.execute(text("SELECT 1"))
        return HealthResponse(status="ready")

    @app.get("/.well-known/security.txt", response_class=PlainTextResponse, tags=["ops"])
    async def security_txt() -> PlainTextResponse:
        content = (
            f"Contact: {cfg.security_txt_contact}\n"
            f"Expires: {cfg.security_txt_expires}\n"
            "Preferred-Languages: en, bn\n"
        )
        return PlainTextResponse(content)

    app.include_router(auth_router)
    app.include_router(ingest_router)
    app.include_router(api_v1_router)

    # Wave 2 router mount hooks (additional adapters/admin extensions)
    for router in extra_routers or ():
        app.include_router(router)

    return app
