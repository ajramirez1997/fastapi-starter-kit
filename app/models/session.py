"""Server-side session ORM model."""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

if TYPE_CHECKING:
    from app.models.user import User


class UserSession(Base, TimestampMixin):
    """One active browser session.

    Only SHA-256 hashes of the opaque session and CSRF tokens are stored, so a
    database leak does not expose usable credentials. Revocation (logout,
    password change/reset) deletes rows.
    """

    __tablename__ = "user_sessions"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}  # noqa: RUF012

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    csrf_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(45))  # max IPv6 length
    user_agent: Mapped[str | None] = mapped_column(String(512))

    user: Mapped["User"] = relationship(
        back_populates="sessions",
        lazy="joined",
    )
