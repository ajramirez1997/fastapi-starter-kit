"""Shared OpenAPI documentation helpers."""

from typing import Any

_COMMON_ERROR_RESPONSES: dict[int | str, dict[str, str]] = {
    400: {"description": "Invalid or expired token"},
    401: {"description": "Authentication required or invalid credentials"},
    403: {"description": "Forbidden (CSRF token missing/invalid, or insufficient role)"},
    404: {"description": "Not found"},
    409: {"description": "Conflict"},
    422: {"description": "Validation error"},
    429: {"description": "Rate limit exceeded"},
}

common_error_responses: dict[int | str, dict[str, Any]] = {
    code: {"description": description} for code, description in _COMMON_ERROR_RESPONSES.items()
}
