"""Repository dependencies (one instance per request, bound to the session)."""

from typing import Annotated

from fastapi import Depends

from app.db.session import DBSession
from app.repositories.login_attempt import LoginAttemptRepository
from app.repositories.session import SessionRepository
from app.repositories.token import TokenRepository
from app.repositories.user import UserRepository


def get_user_repository(db: DBSession) -> UserRepository:
    return UserRepository(db)


def get_session_repository(db: DBSession) -> SessionRepository:
    return SessionRepository(db)


def get_token_repository(db: DBSession) -> TokenRepository:
    return TokenRepository(db)


UserRepositoryDep = Annotated[UserRepository, Depends(get_user_repository)]
SessionRepositoryDep = Annotated[SessionRepository, Depends(get_session_repository)]
TokenRepositoryDep = Annotated[TokenRepository, Depends(get_token_repository)]


def get_login_attempt_repository(db: DBSession) -> LoginAttemptRepository:
    return LoginAttemptRepository(db)


LoginAttemptRepositoryDep = Annotated[LoginAttemptRepository, Depends(get_login_attempt_repository)]
