"""User ORM model."""

import enum
from datetime import datetime

from sqlalchemy import DateTime, String
from sqlalchemy import Enum as SQLAlchemyEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

# Runtime imports (no circularity): session/token models do not import this
# module at runtime — they reference `User` via a string annotation.
from app.models.session import UserSession
from app.models.token import AuthToken


class UserRole(enum.StrEnum):
    """Fixed application roles (RBAC)."""

    USER = "user"
    ADMIN = "admin"


class User(Base, TimestampMixin):
    """Application user account.

    `failed_login_count` / `locked_until` implement progressive login lockout:
    after `max_failed_logins` consecutive failures the account is locked for
    `lockout_minutes`; locked logins fail with the same generic error as wrong
    passwords (no account-state disclosure).
    """

    __tablename__ = "users"
    # Explicit InnoDB + utf8mb4 so behavior does not depend on server defaults.
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}  # noqa: RUF012

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(100))
    role: Mapped[UserRole] = mapped_column(
        SQLAlchemyEnum(
            UserRole,
            native_enum=False,
            length=16,
            # Persist the string values ("user"/"admin"), not member names.
            values_callable=lambda e: [member.value for member in e],
            # DB-level CHECK: defense in depth against non-ORM writes.
            create_constraint=True,
        ),
        default=UserRole.USER,
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(default=True, nullable=False)
    is_verified: Mapped[bool] = mapped_column(default=False, nullable=False)
    failed_login_count: Mapped[int] = mapped_column(default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime)

    # Owning side of the lifecycle: deleting a user removes their sessions
    # and tokens. `raise_on_sql` prevents accidental lazy-loading: callers
    # must explicitly eager-load with selectinload/joinedload.
    sessions: Mapped[list[UserSession]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="raise_on_sql",
    )
    tokens: Mapped[list[AuthToken]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="raise_on_sql",
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"User(id={self.id!r}, email={self.email!r})"
