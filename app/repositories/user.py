"""User persistence."""

from sqlalchemy import Select, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.models.user import User, UserRole


class UserRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def get_by_id(self, user_id: int) -> User | None:
        result = await self._db.execute(select(User).where(User.id == user_id))
        return result.scalar_one_or_none()

    async def increment_failed_login(self, user_id: int) -> int:
        """Atomically bump the failed-login counter and return its new value.

        UPDATE then SELECT (MySQL lacks RETURNING), so parallel guesses cannot
        undercount.
        """
        await self._db.execute(
            update(User)
            .where(User.id == user_id)
            .values(failed_login_count=User.failed_login_count + 1)
        )
        result = await self._db.execute(select(User.failed_login_count).where(User.id == user_id))
        return int(result.scalar_one())

    async def list_users(self, *, offset: int, limit: int) -> list[User]:
        """Paginated user list; callers must clamp `limit` (hard cap 100)."""
        statement: Select[tuple[User]] = select(User).order_by(User.id).offset(offset).limit(limit)
        result = await self._db.execute(statement)
        return list(result.scalars().all())

    async def get_by_email(self, email: str) -> User | None:
        result = await self._db.execute(select(User).where(User.email == email.strip().lower()))
        return result.scalar_one_or_none()

    async def create(
        self,
        *,
        email: str,
        hashed_password: str,
        display_name: str | None = None,
        role: UserRole = UserRole.USER,
    ) -> User:
        user = User(
            email=email.strip().lower(),
            hashed_password=hashed_password,
            display_name=display_name,
            role=role,
        )
        self._db.add(user)
        try:
            await self._db.flush()
        except IntegrityError as exc:
            # Concurrent registration with the same email.
            raise ConflictError("Email already registered") from exc
        await self._db.refresh(user)
        return user

    async def save(self, user: User) -> None:
        """Persist attribute changes (commit happens at request scope)."""
        await self._db.flush()
