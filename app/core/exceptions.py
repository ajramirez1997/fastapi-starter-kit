"""Domain exceptions.

Services raise these; centralized handlers (see `exception_handlers.py`)
convert them into safe, standardized error responses. Exception messages may
be built from request data, so handlers never echo raw exception text for
unexpected (non-AppError) failures.
"""

from typing import Any


class AppError(Exception):
    """Base class for all expected application errors."""

    status_code: int = 500
    code: str = "internal_error"
    message: str = "Internal server error"

    def __init__(
        self,
        message: str | None = None,
        *,
        details: dict[str, Any] | list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(message or self.message)
        if message is not None:
            self.message = message
        self.details = details


class NotFoundError(AppError):
    status_code = 404
    code = "not_found"
    message = "Resource not found"


class ConflictError(AppError):
    status_code = 409
    code = "conflict"
    message = "Resource conflict"


class AuthenticationError(AppError):
    status_code = 401
    code = "unauthenticated"
    message = "Authentication required"


class PermissionDeniedError(AppError):
    status_code = 403
    code = "permission_denied"
    message = "Permission denied"


class EmailNotVerifiedError(AuthenticationError):
    """Correct credentials but the account is not verified yet.

    Reachable only with valid credentials, so this response may safely
    disclose verification status; 403 distinguishes it from bad credentials.
    """

    status_code = 403
    code = "email_not_verified"
    message = "Email not verified"


class InvalidTokenError(AppError):
    """Missing, expired, already-used, or unknown one-time token."""

    status_code = 400
    code = "invalid_token"
    message = "Invalid or expired token"


class ValidationError(AppError):
    """Business-rule validation failure (distinct from schema validation)."""

    status_code = 422
    code = "validation_error"
    message = "Validation failed"


class RateLimitError(AppError):
    status_code = 429
    code = "rate_limited"
    message = "Too many requests"


class ServiceUnavailableError(AppError):
    status_code = 503
    code = "service_unavailable"
    message = "Service temporarily unavailable"
