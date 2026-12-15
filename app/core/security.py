"""Password hashing (Argon2id) and opaque token utilities.

- Passwords: Argon2id via `pwdlib` (the current FastAPI-documented stack;
  passlib is unmaintained). Argon2id is CPU/memory-hard, so hashing and
  verification run in a worker thread to avoid blocking the event loop.
- Session/CSRF/email tokens: 384-bit random, stored only as SHA-256 hashes.
- Session cookies are HMAC-signed with `SECRET_KEY` so the cookie value is
  tamper-proof. This makes `SECRET_KEY` actively used rather than reserved.
- Comparisons: constant time (`hmac.compare_digest`).
"""

import hashlib
import hmac
import secrets

import anyio
from pwdlib import PasswordHash

_password_hasher = PasswordHash.recommended()  # Argon2id

# Verify against this when the account does not exist so that login timing for
# unknown emails matches login timing for wrong passwords (no enumeration).
_DUMMY_HASH = _password_hasher.hash("this-is-not-a-real-password-0123456789")


def sign_session_token(secret_key: str, token: str) -> str:
    """Return `token.signature` where signature is HMAC-SHA256(secret_key, token)."""
    signature = hmac.new(
        secret_key.encode("utf-8"), token.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return f"{token}.{signature}"


def verify_signed_session_token(secret_key: str, signed_token: str) -> str | None:
    """Verify a `token.signature` cookie value; return the raw token if valid."""
    try:
        token_part, signature_part = signed_token.rsplit(".", 1)
    except ValueError:
        return None
    expected = hmac.new(
        secret_key.encode("utf-8"), token_part.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature_part):
        return None
    return token_part


async def hash_password(password: str) -> str:
    """Hash a password with Argon2id, off the event loop."""
    return await anyio.to_thread.run_sync(_password_hasher.hash, password)


async def verify_password(password: str, hashed_password: str) -> bool:
    """Constant-time password verification, off the event loop."""
    return await anyio.to_thread.run_sync(_password_hasher.verify, password, hashed_password)


async def verify_password_or_dummy(password: str) -> None:
    """Burn the same CPU cost as a real verification, for unknown accounts."""
    await anyio.to_thread.run_sync(_password_hasher.verify, password, _DUMMY_HASH)


def generate_token() -> str:
    """384-bit URL-safe opaque token (sessions, CSRF, email, reset)."""
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    """SHA-256 hex digest; the only form of a token we ever persist."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def tokens_match(left: str, right: str) -> bool:
    """Constant-time string comparison."""
    return hmac.compare_digest(left, right)
