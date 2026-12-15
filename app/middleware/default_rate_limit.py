"""App-wide default rate limit for routes without a slowapi decorator.

Why not slowapi's `SlowAPIMiddleware` for this layer: it resolves the route
endpoint from `app.routes` to look up per-endpoint limits, and FastAPI 0.166's
lazy router inclusion (`_IncludedRouter`) does not expose endpoints there —
the middleware would silently exempt every route. The slowapi *decorators*
keep working (they run inside routing), so this middleware only provides the
default safety net and coexists with them.

Fixed window per client IP (in-memory, per process). For multi-worker or
multi-instance deployments, move to a shared backend (e.g. Redis) — noted in
docs/SECURITY.md.
"""

import time
from collections import defaultdict, deque

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.core.config import get_settings
from app.core.exception_handlers import build_error_response
from app.core.rate_limit import client_ip

_PERIOD_SECONDS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}

# Health endpoints are load-balancer probes, not attacker traffic; throttling
# them causes cascading restarts.
EXEMPT_PATHS = frozenset({"/health", "/health/ready"})


def _parse_limit(limit_string: str) -> tuple[int, int]:
    """Parse a `limits`-style string like "100/minute" -> (100, 60)."""
    count, _, period = limit_string.partition("/")
    seconds = _PERIOD_SECONDS.get(period.strip().lower())
    if seconds is None or not count.isdigit():
        raise ValueError(f"Unsupported rate limit string: {limit_string!r}")
    return int(count), seconds


class DefaultRateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: object, *, limit_string: str) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._max_requests, self._window_seconds = _parse_limit(limit_string)
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, now: float) -> None:
        """Drop stale buckets so long-tail IPs cannot grow the dict forever."""
        if len(self._hits) <= 10_000:
            return
        for key in [
            k for k, q in self._hits.items() if not q or now - q[-1] >= self._window_seconds
        ]:
            del self._hits[key]

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        settings = get_settings()
        if not settings.rate_limit_enabled or request.url.path in EXEMPT_PATHS:
            return await call_next(request)

        key = client_ip(request)
        now = time.monotonic()
        self._prune(now)
        window = self._hits[key]
        while window and now - window[0] >= self._window_seconds:
            window.popleft()

        if len(window) >= self._max_requests:
            retry_after = max(1, int(self._window_seconds - (now - window[0])))
            response = build_error_response(
                status_code=429,
                code="rate_limited",
                message="Too many requests",
            )
            response.headers["Retry-After"] = str(retry_after)
            return response

        window.append(now)
        return await call_next(request)
