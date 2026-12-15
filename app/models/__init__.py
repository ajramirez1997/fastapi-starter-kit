"""ORM models. Importing this package registers all tables on `Base.metadata`
(required by tests' create_all and Alembic's autogenerate)."""

from app.models.login_attempt import LoginAttempt
from app.models.session import UserSession
from app.models.token import AuthToken, TokenPurpose
from app.models.user import User, UserRole

__all__ = [
    "AuthToken",
    "LoginAttempt",
    "TokenPurpose",
    "User",
    "UserRole",
    "UserSession",
]
