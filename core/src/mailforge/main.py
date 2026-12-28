"""FastAPI application factory with security headers, security.txt, health & hooks."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from sqlalchemy import text

from mailforge.api_v1 import api_v1_router, ingest_router
from mailforge.audit import configure_logging
from mailforge.auth import router as auth_router
from mailforge.config import Settings, get_settings
from mailforge.db import build_engine, build_session_factory
from mailforge.deps import NullSessionCache
from mailforge.errors import register_exception_handlers
from mailforge.schemas import HealthResponse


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

    register_exception_handlers(app)

    if cfg.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.allowed_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", cfg.csrf_header_name, "Idempotency-Key"],
        )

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
