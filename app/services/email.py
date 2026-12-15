"""Email delivery for authentication flows.

`LoggingEmailSender` is the starter-kit implementation: it logs the action and
never fails. Swap it for an SMTP/API backend behind the same protocol (send
asynchronously via FastAPI BackgroundTasks after the request commits).

In non-production environments the raw token is included in the log line so
flows can be exercised manually; production logs never contain tokens.
"""

from typing import Protocol

from app.core.config import Settings
from app.core.logging import get_logger

logger = get_logger("app.email")


class EmailSender(Protocol):
    async def send_verification_email(self, to: str, token: str) -> None: ...

    async def send_password_reset_email(self, to: str, token: str) -> None: ...

    async def send_registration_alert(self, to: str) -> None: ...


class LoggingEmailSender:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def send_verification_email(self, to: str, token: str) -> None:
        if self._settings.is_prod:
            logger.info("Verification email queued to=%s", to)
        else:
            logger.info("DEV-ONLY verification email to=%s verify_token=%s", to, token)

    async def send_password_reset_email(self, to: str, token: str) -> None:
        if self._settings.is_prod:
            logger.info("Password-reset email queued to=%s", to)
        else:
            logger.info("DEV-ONLY password-reset email to=%s reset_token=%s", to, token)

    async def send_registration_alert(self, to: str) -> None:
        if self._settings.is_prod:
            logger.info("Registration alert queued to=%s", to)
        else:
            logger.info("DEV-ONLY registration alert to=%s", to)
