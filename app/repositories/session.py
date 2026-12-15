"""Session persistence."""

from datetime import datetime
from typing import Any, cast

from sqlalchemy import CursorResult, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.models.session import UserSession


class SessionRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(
        self,
        *,
        user_id: int,
        token_hash: str,
        csrf_token_hash: str,
        expires_at: datetime,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> UserSession:
        session = UserSession(
            user_id=user_id,
            token_hash=token_hash,
            csrf_token_hash=csrf_token_hash,
            expires_at=expires_at,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        self._db.add(session)
        await self._db.flush()
        await self._db.refresh(session)
        return session

    async def get_by_token_hash(self, token_hash: str) -> UserSession | None:
        result = await self._db.execute(
            select(UserSession).where(UserSession.token_hash == token_hash)
        )
        return result.scalar_one_or_none()

    async def get_by_id(self, session_id: int) -> UserSession | None:
        result = await self._db.execute(select(UserSession).where(UserSession.id == session_id))
        return result.scalar_one_or_none()

    async def list_for_user(self, user_id: int) -> list[UserSession]:
        result = await self._db.execute(
            select(UserSession)
            .where(UserSession.user_id == user_id)
            .order_by(UserSession.created_at.desc())
        )
        return list(result.scalars().all())

    async def delete(self, session: UserSession) -> None:
        await self._db.delete(session)
        await self._db.flush()

    async def revoke_all_for_user(
        self, user_id: int, *, except_session_id: int | None = None
    ) -> int:
        """Revoke every session for a user (optionally keeping one alive)."""
        statement = delete(UserSession).where(UserSession.user_id == user_id)
        if except_session_id is not None:
            statement = statement.where(UserSession.id != except_session_id)
        result = cast(CursorResult[Any], await self._db.execute(statement))
        return result.rowcount or 0

    async def delete_expired_for_user(self, user_id: int) -> int:
        """Hygiene: remove this user's already-expired sessions."""
        result = cast(
            CursorResult[Any],
            await self._db.execute(
                delete(UserSession).where(
                    UserSession.user_id == user_id,
                    UserSession.expires_at <= utcnow(),
                )
            ),
        )
        return result.rowcount or 0
