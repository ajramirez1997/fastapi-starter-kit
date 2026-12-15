"""Per-IP login-attempt persistence."""

from datetime import datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.models.login_attempt import LoginAttempt


class LoginAttemptRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def record_failure(
        self,
        ip_address: str,
        *,
        max_failed_logins: int,
        lockout_base_minutes: int,
    ) -> tuple[int, datetime | None]:
        """Record a failed login for `ip_address`.

        Returns `(new_failed_count, locked_until)`. When the count crosses the
        threshold, `locked_until` is set using an escalating delay so repeated
        abuse is punished increasingly severely.
        """
        now = utcnow()
        # Fetch or create the row.
        result = await self._db.execute(
            select(LoginAttempt).where(LoginAttempt.ip_address == ip_address)
        )
        row = result.scalar_one_or_none()
        if row is None:
            row = LoginAttempt(ip_address=ip_address, failed_count=0)
            self._db.add(row)

        row.failed_count += 1
        row.updated_at = now

        # Escalating lockout only once past the threshold.
        if row.failed_count >= max_failed_logins:
            minutes = LoginAttempt.escalating_lockout_minutes(
                row.failed_count, lockout_base_minutes, max_failed_logins
            )
            row.locked_until = now + timedelta(minutes=minutes)
        else:
            row.locked_until = None

        await self._db.flush()
        return row.failed_count, row.locked_until

    async def is_locked(self, ip_address: str) -> bool:
        """True if `ip_address` is currently locked out."""
        result = await self._db.execute(
            select(LoginAttempt).where(LoginAttempt.ip_address == ip_address)
        )
        row = result.scalar_one_or_none()
        if row is None or row.locked_until is None:
            return False
        return row.locked_until > utcnow()

    async def reset(self, ip_address: str) -> None:
        """Clear failed-login state for `ip_address` (called on successful login)."""
        await self._db.execute(delete(LoginAttempt).where(LoginAttempt.ip_address == ip_address))
        await self._db.flush()

    async def purge_expired(self, older_than: datetime) -> int:
        """Remove lockout rows older than `older_than` (maintenance job)."""
        result = cast(
            CursorResult[Any],
            await self._db.execute(
                delete(LoginAttempt).where(LoginAttempt.updated_at < older_than)
            ),
        )
        return result.rowcount or 0
