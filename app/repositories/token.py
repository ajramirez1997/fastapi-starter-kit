"""Single-use authentication token persistence."""

from datetime import datetime
from typing import Any, cast

from sqlalchemy import (
    CursorResult,
    delete,
    select,
    update,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.models.token import AuthToken, TokenPurpose


class TokenRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(
        self,
        *,
        user_id: int,
        purpose: TokenPurpose,
        token_hash: str,
        expires_at: datetime,
    ) -> AuthToken:
        record = AuthToken(
            user_id=user_id,
            purpose=purpose,
            token_hash=token_hash,
            expires_at=expires_at,
        )
        self._db.add(record)
        await self._db.flush()
        await self._db.refresh(record)
        return record

    async def get_by_hash(self, token_hash: str, purpose: TokenPurpose) -> AuthToken | None:
        result = await self._db.execute(
            select(AuthToken).where(
                AuthToken.token_hash == token_hash,
                AuthToken.purpose == purpose,
            )
        )
        return result.scalar_one_or_none()

    async def mark_used(self, record: AuthToken) -> bool:
        """Atomically mark a one-time token as used.

        Returns True if this call was the one that consumed it; False if it was
        already used (concurrent double-use attempt).
        """
        result = cast(
            CursorResult[Any],
            await self._db.execute(
                update(AuthToken)
                .where(AuthToken.id == record.id, AuthToken.used_at.is_(None))
                .values(used_at=utcnow())
            ),
        )
        return bool(result.rowcount or 0)

    async def invalidate_all_for_user(self, user_id: int, purpose: TokenPurpose) -> int:
        """Drop outstanding tokens for a user/purpose (e.g. before re-issuing)."""
        result = cast(
            CursorResult[Any],
            await self._db.execute(
                delete(AuthToken).where(
                    AuthToken.user_id == user_id,
                    AuthToken.purpose == purpose,
                    AuthToken.used_at.is_(None),
                )
            ),
        )
        return result.rowcount or 0
