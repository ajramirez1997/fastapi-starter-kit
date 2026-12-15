"""Authentication cookie helpers.

Two cookies are issued per login:
- session cookie: HttpOnly (invisible to JavaScript), carries the opaque
  session token.
- CSRF cookie: readable by JavaScript (double-submit pattern), carries the
  CSRF token that must be echoed in the X-CSRF-Token header on every
  state-changing request.

Both are Secure in production and SameSite=Lax (blocks most cross-site POSTs;
the CSRF header check blocks the rest).
"""

from dataclasses import dataclass
from typing import Literal

from fastapi import Response

from app.core.config import Settings


@dataclass(slots=True, frozen=True)
class _CookieOptions:
    max_age: int
    secure: bool
    samesite: Literal["lax", "strict", "none"]
    path: str


def _cookie_options(settings: Settings) -> _CookieOptions:
    return _CookieOptions(
        max_age=settings.session_ttl_minutes * 60,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def set_auth_cookies(
    response: Response,
    *,
    session_token: str,
    csrf_token: str,
    settings: Settings,
) -> None:
    options = _cookie_options(settings)
    response.set_cookie(
        settings.session_cookie_name,
        session_token,
        httponly=True,
        max_age=options.max_age,
        secure=options.secure,
        samesite=options.samesite,
        path=options.path,
    )
    # Readable by the frontend so it can echo the token in a header.
    response.set_cookie(
        settings.csrf_cookie_name,
        csrf_token,
        httponly=False,
        max_age=options.max_age,
        secure=options.secure,
        samesite=options.samesite,
        path=options.path,
    )


def clear_auth_cookies(response: Response, settings: Settings) -> None:
    options = _cookie_options(settings)
    response.delete_cookie(
        settings.session_cookie_name,
        httponly=True,
        secure=options.secure,
        samesite=options.samesite,
        path=options.path,
    )
    response.delete_cookie(
        settings.csrf_cookie_name,
        httponly=False,
        secure=options.secure,
        samesite=options.samesite,
        path=options.path,
    )
