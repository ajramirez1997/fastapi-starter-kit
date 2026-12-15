"""Security response headers (OWASP Secure Headers).

Applied to every response. HSTS is added only in production, where the app is
expected to run behind TLS; the header on plain HTTP responses is meaningless
and would advertise an HTTPS expectation the deployment may not meet yet.

`Cache-Control: no-store` follows the OWASP Session Management Cheat Sheet:
responses that set or depend on auth cookies must never be cached. For a pure
JSON API, applying it globally is the safe default.
"""

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Cache-Control", "no-store"),
    ("Pragma", "no-cache"),
)

_HSTS_HEADER = "max-age=63072000; includeSubDomains"  # 2 years


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: object, *, hsts: bool = False) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._hsts = hsts

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        for name, value in _SECURITY_HEADERS:
            response.headers.setdefault(name, value)
        if self._hsts:
            response.headers.setdefault("Strict-Transport-Security", _HSTS_HEADER)
        return response
