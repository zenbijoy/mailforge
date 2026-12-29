"""RFC 9457 (application/problem+json) errors and FastAPI exception handlers."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

PROBLEM_MEDIA_TYPE = "application/problem+json"


class ProblemError(Exception):
    """Structured API error rendered as RFC 9457 problem+json."""

    def __init__(
        self,
        *,
        status: int,
        title: str,
        detail: str,
        error_type: str = "about:blank",
        instance: str | None = None,
        extensions: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status = status
        self.title = title
        self.detail = detail
        self.error_type = error_type
        self.instance = instance
        self.extensions = extensions or {}
        self.headers = headers


def problem_response(
    *,
    status: int,
    title: str,
    detail: str,
    error_type: str = "about:blank",
    instance: str | None = None,
    extensions: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "type": error_type,
        "title": title,
        "status": status,
        "detail": detail,
    }
    if instance:
        body["instance"] = instance
    if extensions:
        body.update(extensions)
    return JSONResponse(
        status_code=status,
        content=body,
        media_type=PROBLEM_MEDIA_TYPE,
        headers=headers,
    )


def not_found_error(detail: str = "Resource not found.") -> ProblemError:
    """Return 404 (never 403) for missing or cross-tenant resources."""
    return ProblemError(
        status=404,
        title="Not Found",
        detail=detail,
        error_type="https://mailforge.dev/problems/not-found",
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Attach RFC 9457 exception handlers to the FastAPI app."""

    @app.exception_handler(ProblemError)
    async def _handle_problem(request: Request, exc: ProblemError) -> JSONResponse:
        return problem_response(
            status=exc.status,
            title=exc.title,
            detail=exc.detail,
            error_type=exc.error_type,
            instance=exc.instance or str(request.url.path),
            extensions=exc.extensions,
            headers=exc.headers,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return problem_response(
            status=exc.status_code,
            title="HTTP Error",
            detail=str(exc.detail),
            instance=str(request.url.path),
            headers=dict(exc.headers) if exc.headers else None,
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Omit raw input values so passwords/OTPs/tokens are never echoed back.
        sanitized_errors = [
            {
                "loc": list(err.get("loc", ())),
                "msg": err.get("msg", "Invalid value"),
                "type": err.get("type", "value_error"),
            }
            for err in exc.errors()
        ]
        return problem_response(
            status=422,
            title="Validation Error",
            detail="Request validation failed.",
            error_type="https://mailforge.dev/problems/validation-error",
            instance=str(request.url.path),
            extensions={"errors": sanitized_errors},
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected(request: Request, _exc: Exception) -> JSONResponse:
        # Type only: exception messages may contain secrets/message bodies.
        logging.getLogger("mailforge").error(
            "unhandled_exception type=%s path=%s", type(_exc).__name__, request.url.path
        )
        return problem_response(
            status=500,
            title="Internal Server Error",
            detail="An unexpected error occurred.",
            error_type="https://mailforge.dev/problems/internal-error",
            instance=str(request.url.path),
        )
