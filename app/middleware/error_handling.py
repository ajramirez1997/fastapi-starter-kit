"""Outer error-handling middleware: guaranteed standardized 500s.

Starlette's `ServerErrorMiddleware` sends the registered error response and
then re-raises (so servers log the error), which means ASGI clients see a
raised exception rather than the response body. This middleware catches
unhandled exceptions below it and converts them into the standard error
envelope deterministically, with the full traceback logged and nothing
sensitive exposed to the client.

The registered `Exception` handler (`exception_handlers.py`) remains as a
backstop for errors raised outside this middleware's scope.
"""

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.core.exceptions import AppError
from app.core.logging import get_logger

logger = get_logger("app.error")


class ErrorHandlingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        try:
            return await call_next(request)
        except AppError:
            # Expected app errors are handled by registered handlers; if one
            # reaches here it means the handler layer was skipped. Re-raise so
            # the standard handler path stays authoritative.
            raise
        except Exception as exc:
            logger.exception("Unhandled exception: %s", exc)
            from app.core.exception_handlers import build_error_response

            return build_error_response(
                status_code=500,
                code="internal_error",
                message="Internal server error",
            )
