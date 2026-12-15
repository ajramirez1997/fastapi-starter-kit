"""Service dependencies."""

from typing import Annotated

from fastapi import Depends

from app.core.config import get_settings
from app.db.session import DBSession
from app.dependencies.repositories import (
    LoginAttemptRepositoryDep,
    SessionRepositoryDep,
    TokenRepositoryDep,
    UserRepositoryDep,
)
from app.services.auth import AuthService
from app.services.email import EmailSender, LoggingEmailSender


def get_email_sender() -> EmailSender:
    """Swap for a real SMTP/API implementation behind the same protocol."""
    return LoggingEmailSender(get_settings())


def get_auth_service(
    db: DBSession,
    email: Annotated[EmailSender, Depends(get_email_sender)],
    users: UserRepositoryDep,
    sessions: SessionRepositoryDep,
    tokens: TokenRepositoryDep,
    login_attempts: LoginAttemptRepositoryDep,
) -> AuthService:
    return AuthService(
        users=users,
        sessions=sessions,
        tokens=tokens,
        login_attempts=login_attempts,
        email=email,
        db=db,
    )


EmailSenderDep = Annotated[EmailSender, Depends(get_email_sender)]
AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
