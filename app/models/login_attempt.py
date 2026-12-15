"""Per-IP login attempt tracking for lockout abuse prevention.

Tracks failed login counts per IP address with escalating lockout delays so an
attacker can't lock out arbitrary accounts by trying wrong passwords against
them. IP-based lockout complements (not replaces) per-account lockout.
"""

from datetime import datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin


class LoginAttempt(Base, TimestampMixin):
    """One row per client IP, recording failed-login count and lockout state."""

    __tablename__ = "login_attempts"
    __table_args__ = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}  # noqa: RUF012

    ip_address: Mapped[str] = mapped_column(String(45), primary_key=True)  # max IPv6 length
    failed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime)

    @classmethod
    def escalating_lockout_minutes(
        cls, failed_count: int, base_minutes: int, threshold: int
    ) -> int:
        """Escalating lockout: base_minutes * 2^(failed_count // threshold - 1).

        Examples (base=15, threshold=5):
          5 failures  -> 15 min
          10 failures -> 30 min
          15 failures -> 60 min
          20 failures -> 120 min
        """
        if failed_count < threshold:
            return 0
        exponent = failed_count // threshold - 1
        return int(base_minutes) * int(2**exponent)
