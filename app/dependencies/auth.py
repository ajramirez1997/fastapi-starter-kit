"""Reusable authentication and authorization dependencies.

- `get_current_user` resolves the session cookie to (user, session); expired,
  revoked, or inactive states all yield the same generic 401.
- `CurrentUser` is the annotated alias endpoints declare.
- `require_roles(*roles)` builds RBAC dependencies; `AdminUser` is the
  ready-made admin alias.
- `verify_csrf` enforces the double-submit CSRF token bound to the session;
  `CSRFProtected` is the alias for state-changing endpoints.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Request

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, PermissionDeniedError
from app.core.security import hash_token, tokens_match, verify_signed_session_token
from app.db.base import utcnow
from app.db.session import DBSession
from app.models.session import UserSession
from app.models.user import User, UserRole
from app.repositories.session import SessionRepository
from app.repositories.user import UserRepository


@dataclass(slots=True)
class AuthContext:
    """The authenticated principal and its live session."""

    user: User
    session: UserSession


async def get_current_user(request: Request, db: DBSession) -> AuthContext:
    signed_token = request.cookies.get(get_settings().session_cookie_name, "")
    if not signed_token:
        raise AuthenticationError()

    # Verify the HMAC signature before touching the database: a tampered
    # cookie is rejected without any lookup, so SECRET_KEY actively protects
    # the session cookie.
    token = verify_signed_session_token(get_settings().secret_key, signed_token)
    if token is None:
        raise AuthenticationError()

    session = await SessionRepository(db).get_by_token_hash(hash_token(token))
    if session is None or session.expires_at <= utcnow():
        raise AuthenticationError()

    user = await UserRepository(db).get_by_id(session.user_id)
    if user is None or not user.is_active:
        raise AuthenticationError()

    return AuthContext(user=user, session=session)


CurrentUser = Annotated[AuthContext, Depends(get_current_user)]


def require_roles(*roles: UserRole) -> Callable[[AuthContext], Awaitable[AuthContext]]:
    """Build a dependency enforcing one of the given roles (RBAC)."""

    async def dependency(current: CurrentUser) -> AuthContext:
        if current.user.role not in roles:
            raise PermissionDeniedError("Insufficient role")
        return current

    return dependency


AdminUser = Annotated[AuthContext, Depends(require_roles(UserRole.ADMIN))]


async def verify_csrf(request: Request, current: CurrentUser) -> AuthContext:
    """Double-submit CSRF check bound to the session.

    The header token must equal the CSRF cookie (attacker sites cannot read or
    set our cookie, nor send the header cross-site), and its hash must match
    the value stored on the session row (defeats cookie-tossing).
    """
    settings = get_settings()
    header_token = request.headers.get("x-csrf-token", "")
    cookie_token = request.cookies.get(settings.csrf_cookie_name, "")
    if not header_token or not tokens_match(header_token, cookie_token):
        raise PermissionDeniedError("CSRF token missing or invalid")
    if not tokens_match(hash_token(header_token), current.session.csrf_token_hash):
        raise PermissionDeniedError("CSRF token missing or invalid")
    return current


CSRFProtected = Annotated[AuthContext, Depends(verify_csrf)]
