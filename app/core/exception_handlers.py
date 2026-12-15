"""Centralized exception handlers producing the standard error envelope.

Security properties:
- Unexpected exceptions become a generic 500; details go to logs only.
- Pydantic validation errors are reduced to loc/msg/type (no input values
  echoed back).
- HTTPException headers (e.g. WWW-Authenticate) are preserved.
"""

from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.exceptions import AppError
from app.core.logging import get_logger, request_id_var
from app.schemas.error import ErrorBody, ErrorResponse

logger = get_logger("app.error")

EventHandler = Callable[[Request, Exception], Awaitable[JSONResponse]]


def build_error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    details: dict[str, Any] | list[dict[str, Any]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body = ErrorResponse(
        error=ErrorBody(code=code, message=message, details=details),
        request_id=request_id_var.get(),
    )
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(exclude_none=True),
        headers=headers,
    )


async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    """Expected application errors: safe, intentional messages."""
    return build_error_response(
        status_code=exc.status_code,
        code=exc.code,
        message=exc.message,
        details=exc.details,
    )


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """Framework HTTP errors (404 routing, 405 method, etc.)."""
    return build_error_response(
        status_code=exc.status_code,
        code="http_error",
        message=str(exc.detail),
        headers=getattr(exc, "headers", None),
    )


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Schema validation errors: only field location, message, and type."""
    details: list[dict[str, Any]] = [
        {
            "loc": ".".join(str(part) for part in error.get("loc", [])),
            "msg": error.get("msg", "invalid value"),
            "type": error.get("type", "value_error"),
        }
        for error in exc.errors()
    ]
    return build_error_response(
        status_code=422,
        code="validation_error",
        message="Request validation failed",
        details=details,
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Unexpected errors: log everything, expose nothing."""
    logger.exception("Unhandled exception: %s", exc)
    return build_error_response(
        status_code=500,
        code="internal_error",
        message="Internal server error",
    )


async def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded) -> JSONResponse:
    """slowapi rate-limit violations in the standard envelope."""
    response = build_error_response(
        status_code=429,
        code="rate_limited",
        message="Too many requests",
    )
    retry_after = getattr(exc, "retry_after", None)
    response.headers["Retry-After"] = str(int(retry_after)) if retry_after else "60"
    return response


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, app_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, validation_exception_handler)  # type: ignore[arg-type]
    app.add_exception_handler(Exception, unhandled_exception_handler)
    app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)  # type: ignore[arg-type]
