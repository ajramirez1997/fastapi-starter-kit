"""Rate limiting (slowapi / `limits`).

Two layers:
- endpoint decorators (`rate_limit("auth" | "email")`) for sensitive flows;
- an app-wide default limit via `DefaultRateLimitMiddleware`
  (see app/middleware/default_rate_limit.py for why it is in-house).

Keying: client IP. `X-Forwarded-For` is client-supplied and forgeable, so it is
only honoured when `TRUSTED_PROXIES` is set to the number of trusted reverse
proxies in front of the app; otherwise the direct socket peer is used. Even
then, a directly-connected attacker can forge enough hops to shift the window,
so production deployments should enforce rate limits at the edge (ingress /
WAF / reverse proxy) in addition to here.
"""

import ipaddress
from collections.abc import Callable
from typing import Literal

from fastapi import Request
from slowapi import Limiter

from app.core.config import get_settings


def client_ip(request: Request) -> str:
    """Best-effort client IP with trusted-proxy awareness.

    `socket_ip` (the direct TCP peer) is always trustworthy. `X-Forwarded-For`
    is client-supplied and forgeable, so it is only honoured when
    `TRUSTED_PROXIES` is set to the number of trusted reverse proxies in front
    of the app; otherwise the direct socket peer is used. Production
    deployments should enforce rate limits at the edge (ingress / WAF / reverse
    proxy) in addition to here.
    """
    settings = get_settings()
    socket_ip = request.client.host if request.client else "unknown"
    if settings.trusted_proxies <= 0:
        return socket_ip

    forwarded = request.headers.get("x-forwarded-for", "")
    if not forwarded:
        return socket_ip
    candidates = [part.strip() for part in forwarded.split(",") if part.strip()]
    # With `trusted_proxies` trusted hops, the client address sits at index
    # `-(trusted_proxies + 1)` (rightmost entry in X-Forwarded-For is closest
    # to us). Require strictly more hops than the trust depth so a single
    # forged header cannot shift the window.
    if len(candidates) < settings.trusted_proxies:
        return socket_ip
    candidate = candidates[-settings.trusted_proxies]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return socket_ip


def _key_func(request: Request) -> str:
    return client_ip(request)


# headers_enabled=False: slowapi's header injection requires every decorated
# endpoint to declare a `response` argument. Retry-After is added by our own
# 429 handlers instead.
limiter = Limiter(key_func=_key_func)


def rate_limit(
    scope: Literal["auth", "email"],
) -> Callable[[Callable[..., object]], Callable[..., object]]:
    """Endpoint decorator applying the configured limit for a scope.

    Limits are read from settings at import time (env is fixed by then).
    """
    settings = get_settings()
    if not settings.rate_limit_enabled:
        return lambda endpoint: endpoint
    limit_string = settings.rate_limit_auth if scope == "auth" else settings.rate_limit_email
    return limiter.limit(limit_string)
