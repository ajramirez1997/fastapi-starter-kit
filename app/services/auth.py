"""Authentication business logic.

Flows: registration (+email verification), login (rate limited upstream,
progressive lockout here), logout, email verification/resend, forgot/reset
password, and password change. All one-time tokens are generated here, stored
hashed by repositories, and sent via `EmailSender`.

Security properties implemented here:
- Unknown-email logins burn the same Argon2id cost as real ones (no timing or
  existence oracle); every login failure uses one generic message.
- Silent account lockout after `max_failed_logins` consecutive failures.
- Password reset revokes all sessions; password change revokes all *other*
  sessions (the current one stays logged in).
- Tokens are 384-bit random, single-use, expiring, and persisted only hashed.
"""

import re
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.exceptions import (
    AuthenticationError,
    EmailNotVerifiedError,
    InvalidTokenError,
    ValidationError,
)
from app.core.logging import get_logger
from app.core.passwords import is_common_password
from app.core.security import (
    generate_token,
    hash_password,
    hash_token,
    sign_session_token,
    verify_password,
    verify_password_or_dummy,
)
from app.db.base import utcnow
from app.models.session import UserSession
from app.models.token import AuthToken, TokenPurpose
from app.models.user import User
from app.repositories.login_attempt import LoginAttemptRepository
from app.repositories.session import SessionRepository
from app.repositories.token import TokenRepository
from app.repositories.user import UserRepository
from app.services.email import EmailSender

logger = get_logger("app.security")

# Control characters (log-injection / storage hygiene) never belong in a
# user-agent string; keep printable content only, hard-capped at 512 chars.
_USER_AGENT_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _sanitize_user_agent(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = _USER_AGENT_CONTROL_CHARS.sub("", value)[:512].strip()
    return cleaned or None


@dataclass(slots=True)
class LoginResult:
    user: User
    session_token: str
    csrf_token: str


class AuthService:
    def __init__(
        self,
        *,
        users: UserRepository,
        sessions: SessionRepository,
        tokens: TokenRepository,
        login_attempts: LoginAttemptRepository,
        email: EmailSender,
        db: AsyncSession,
        settings: Settings | None = None,
    ) -> None:
        self._users = users
        self._sessions = sessions
        self._tokens = tokens
        self._login_attempts = login_attempts
        self._email = email
        self._db = db
        self._settings = settings or get_settings()

    # --- Registration & email verification ----------------------------------

    async def register(self, *, email: str, password: str, display_name: str | None = None) -> User:
        """Create an account, or alert the owner if it already exists.

        Always returns successfully and sends email, so an attacker cannot
        distinguish a new registration from an existing account (no
        enumeration). The returned user is the account that owns `email`.
        """
        if is_common_password(password):
            raise ValidationError("Password is too common; choose a stronger one.")
        hashed = await hash_password(password)
        existing = await self._users.get_by_email(email)
        if existing is not None:
            # Same response either way; notify the legitimate owner.
            if existing.is_active and not existing.is_verified:
                await self._issue_verification_email(existing)
            else:
                await self._email.send_registration_alert(existing.email)
            logger.info(
                "registration attempt for existing email user_id=%s",
                existing.id,
                extra={"event": "registration_existing_email"},
            )
            return existing
        user = await self._users.create(
            email=email,
            hashed_password=hashed,
            display_name=display_name,
        )
        await self._issue_verification_email(user)
        logger.info("user registered user_id=%s", user.id, extra={"event": "user_registered"})
        return user

    async def _issue_verification_email(self, user: User) -> None:
        token = generate_token()
        await self._tokens.create(
            user_id=user.id,
            purpose=TokenPurpose.EMAIL_VERIFICATION,
            token_hash=hash_token(token),
            expires_at=utcnow() + timedelta(minutes=self._settings.verification_token_ttl_minutes),
        )
        await self._email.send_verification_email(user.email, token)

    async def verify_email(self, *, token: str) -> None:
        record = await self._get_valid_token(token, TokenPurpose.EMAIL_VERIFICATION)
        user = await self._users.get_by_id(record.user_id)
        if user is None:
            raise InvalidTokenError()
        user.is_verified = True
        await self._users.save(user)
        await self._tokens.mark_used(record)
        logger.info("email verified user_id=%s", user.id, extra={"event": "email_verified"})

    async def resend_verification(self, *, email: str) -> None:
        """Silent for unknown/verified accounts (no enumeration)."""
        user = await self._users.get_by_email(email)
        if user is not None and not user.is_verified and user.is_active:
            await self._issue_verification_email(user)

    # --- Login / logout -------------------------------------------------------

    async def login(
        self, *, email: str, password: str, ip_address: str | None, user_agent: str | None
    ) -> LoginResult:
        # IP-based lockout check happens before any database lookup for the
        # account, so an attacker can't use response timing to distinguish
        # a locked IP from a valid account.
        if ip_address and await self._login_attempts.is_locked(ip_address):
            logger.warning(
                "login blocked (IP locked) ip=%s",
                ip_address,
                extra={"event": "login_blocked_ip_locked"},
            )
            raise AuthenticationError("Invalid email or password")

        user = await self._users.get_by_email(email)
        if user is None:
            await verify_password_or_dummy(password)
            await self._record_login_failure(ip_address)
            logger.info(
                "login failed (unknown email) ip=%s",
                ip_address,
                extra={"event": "login_failed"},
            )
            raise AuthenticationError("Invalid email or password")

        now = utcnow()
        if user.locked_until is not None and user.locked_until > now:
            # Locked accounts must burn the same hash time as any other failed
            # login, otherwise the faster response reveals the account exists
            # and is locked.
            await verify_password_or_dummy(password)
            await self._record_login_failure(ip_address)
            logger.warning(
                "login blocked (account locked) user_id=%s ip=%s",
                user.id,
                ip_address,
                extra={"event": "login_blocked_locked"},
            )
            raise AuthenticationError("Invalid email or password")

        if not await verify_password(password, user.hashed_password):
            # Atomic single-UPDATE increment: parallel guesses cannot undercount.
            count = await self._users.increment_failed_login(user.id)
            if count >= self._settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=self._settings.lockout_minutes)
                user.failed_login_count = 0
                await self._users.save(user)
                logger.warning(
                    "account locked user_id=%s ip=%s",
                    user.id,
                    ip_address,
                    extra={"event": "account_locked"},
                )
            await self._record_login_failure(ip_address)
            logger.info(
                "login failed (bad password) user_id=%s ip=%s",
                user.id,
                ip_address,
                extra={"event": "login_failed"},
            )
            # Security bookkeeping must survive the failed request: the request
            # scope would otherwise roll this write back when we raise.
            await self._db.commit()
            raise AuthenticationError("Invalid email or password")

        if not user.is_active:
            await self._record_login_failure(ip_address)
            logger.warning(
                "login blocked (inactive) user_id=%s",
                user.id,
                extra={"event": "login_blocked_inactive"},
            )
            raise AuthenticationError("Invalid email or password")
        if not user.is_verified:
            await self._record_login_failure(ip_address)
            logger.info(
                "login blocked (unverified) user_id=%s ip=%s",
                user.id,
                ip_address,
                extra={"event": "login_blocked_unverified"},
            )
            raise EmailNotVerifiedError()

        user.failed_login_count = 0
        user.locked_until = None
        user.last_login_at = now
        await self._users.save(user)

        # Reset IP-based failure tracking on successful login.
        if ip_address:
            await self._login_attempts.reset(ip_address)

        # Hygiene: drop this user's expired sessions before creating the new one.
        await self._sessions.delete_expired_for_user(user.id)

        raw_session_token = generate_token()
        signed_session_token = sign_session_token(self._settings.secret_key, raw_session_token)
        raw_csrf_token = generate_token()
        await self._sessions.create(
            user_id=user.id,
            token_hash=hash_token(raw_session_token),
            csrf_token_hash=hash_token(raw_csrf_token),
            expires_at=now + timedelta(minutes=self._settings.session_ttl_minutes),
            ip_address=ip_address,
            user_agent=_sanitize_user_agent(user_agent),
        )
        logger.info(
            "login succeeded user_id=%s ip=%s",
            user.id,
            ip_address,
            extra={"event": "login_succeeded"},
        )
        return LoginResult(
            user=user,
            session_token=signed_session_token,
            csrf_token=raw_csrf_token,
        )

    async def _record_login_failure(self, ip_address: str | None) -> None:
        """Record a failed login attempt against an IP address.

        Escalating lockout delays make repeated abuse increasingly costly.
        """
        if not ip_address:
            return
        await self._login_attempts.record_failure(
            ip_address,
            max_failed_logins=self._settings.max_failed_logins,
            lockout_base_minutes=self._settings.lockout_minutes,
        )

    async def logout(self, *, session: UserSession) -> None:
        await self._sessions.delete(session)
        logger.info("logout user_id=%s", session.user_id, extra={"event": "logout"})

    # --- Password management ---------------------------------------------------

    async def change_password(
        self,
        *,
        user: User,
        session: UserSession,
        current_password: str,
        new_password: str,
    ) -> None:
        if not await verify_password(current_password, user.hashed_password):
            logger.warning(
                "password change rejected (wrong current) user_id=%s",
                user.id,
                extra={"event": "password_change_rejected"},
            )
            raise AuthenticationError("Current password is incorrect")
        if is_common_password(new_password):
            raise ValidationError("Password is too common; choose a stronger one.")
        hashed = await hash_password(new_password)
        user.hashed_password = hashed
        await self._users.save(user)
        # A password change invalidates any outstanding reset links.
        await self._tokens.invalidate_all_for_user(user.id, TokenPurpose.PASSWORD_RESET)
        # Revoke every other session; the current one stays logged in.
        await self._sessions.revoke_all_for_user(user.id, except_session_id=session.id)
        logger.info("password changed user_id=%s", user.id, extra={"event": "password_changed"})

    async def request_password_reset(self, *, email: str) -> None:
        """Silent for unknown accounts (no enumeration); re-issue replaces
        outstanding reset tokens."""
        user = await self._users.get_by_email(email)
        if user is None or not user.is_active:
            return
        await self._tokens.invalidate_all_for_user(user.id, TokenPurpose.PASSWORD_RESET)
        token = generate_token()
        await self._tokens.create(
            user_id=user.id,
            purpose=TokenPurpose.PASSWORD_RESET,
            token_hash=hash_token(token),
            expires_at=utcnow() + timedelta(minutes=self._settings.reset_token_ttl_minutes),
        )
        await self._email.send_password_reset_email(user.email, token)
        logger.info(
            "password reset requested user_id=%s",
            user.id,
            extra={"event": "password_reset_requested"},
        )

    async def reset_password(self, *, token: str, new_password: str) -> None:
        record = await self._get_valid_token(token, TokenPurpose.PASSWORD_RESET)
        user = await self._users.get_by_id(record.user_id)
        if user is None:
            raise InvalidTokenError()
        if is_common_password(new_password):
            raise ValidationError("Password is too common; choose a stronger one.")
        hashed = await hash_password(new_password)
        user.hashed_password = hashed
        user.failed_login_count = 0
        user.locked_until = None
        await self._users.save(user)
        consumed = await self._tokens.mark_used(record)
        if not consumed:
            raise InvalidTokenError()
        # A reset means the credentials may be compromised: kill every session.
        await self._sessions.revoke_all_for_user(user.id)
        logger.warning(
            "password reset completed user_id=%s",
            user.id,
            extra={"event": "password_reset_completed"},
        )

    # --- helpers -----------------------------------------------------------------

    async def _get_valid_token(self, raw_token: str, purpose: TokenPurpose) -> AuthToken:
        record = await self._tokens.get_by_hash(hash_token(raw_token), purpose)
        if record is None or record.used_at is not None or record.expires_at <= utcnow():
            raise InvalidTokenError()
        return record
