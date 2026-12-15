"""Forgot/reset password flow tests."""

from datetime import timedelta

from httpx import AsyncClient

from app.db.base import utcnow
from app.models.token import TokenPurpose
from tests.helpers import (
    TEST_PASSWORD,
    CapturingEmailSender,
    login,
    register_user,
    register_verified_user,
)

NEW_PASSWORD = "FreshSaddle!77z"


async def test_forgot_password_response_is_generic(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    known = await client.post("/api/v1/auth/forgot-password", json={"email": "known@example.com"})
    await register_user(client, email_sender, email="known@example.com")
    known_after_register = await client.post(
        "/api/v1/auth/forgot-password", json={"email": "known@example.com"}
    )
    unknown = await client.post("/api/v1/auth/forgot-password", json={"email": "ghost@example.com"})
    # Identical response regardless of account existence (no enumeration)...
    assert known.json() == unknown.json() == known_after_register.json()
    # ...but the real account received a token.
    assert "known@example.com" in email_sender.resets


async def test_reset_password_completes_flow(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="reset@example.com")
    await client.post("/api/v1/auth/forgot-password", json={"email": "reset@example.com"})
    token = email_sender.resets["reset@example.com"]

    response = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": NEW_PASSWORD},
    )
    assert response.status_code == 200

    old_login = await login(client, email="reset@example.com", password=TEST_PASSWORD)
    assert old_login.status_code == 401
    new_login = await login(client, email="reset@example.com", password=NEW_PASSWORD)
    assert new_login.status_code == 200


async def test_reset_token_is_single_use(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="reuse@example.com")
    await client.post("/api/v1/auth/forgot-password", json={"email": "reuse@example.com"})
    token = email_sender.resets["reuse@example.com"]

    first = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": NEW_PASSWORD},
    )
    assert first.status_code == 200

    second = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": "AnotherPass!33k"},
    )
    assert second.status_code == 400


async def test_reset_revokes_existing_sessions(
    client: AsyncClient,
    app: object,
    email_sender: CapturingEmailSender,
) -> None:
    await register_verified_user(client, email_sender, email="revoke@example.com")
    await login(client, email="revoke@example.com", password=TEST_PASSWORD)
    assert (await client.get("/api/v1/users/me")).status_code == 200

    await client.post("/api/v1/auth/forgot-password", json={"email": "revoke@example.com"})
    token = email_sender.resets["revoke@example.com"]
    await client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": NEW_PASSWORD},
    )

    me = await client.get("/api/v1/users/me")
    assert me.status_code == 401  # old session dead


async def test_expired_reset_token_rejected(
    client: AsyncClient,
    session_factory: object,
    app: object,
    email_sender: CapturingEmailSender,
) -> None:
    """A reset token past its expiry behaves like any invalid token."""

    from app.core.security import generate_token, hash_token
    from app.repositories.token import TokenRepository
    from app.repositories.user import UserRepository

    await register_verified_user(client, email_sender, email="expired@example.com")
    user_row = None
    async with (session_factory)() as session:  # type: ignore[operator]
        typed = session
        repo = UserRepository(typed)
        user_row = await repo.get_by_email("expired@example.com")
        assert user_row is not None
        raw_token = generate_token()
        await TokenRepository(typed).create(
            user_id=user_row.id,
            purpose=TokenPurpose.PASSWORD_RESET,
            token_hash=hash_token(raw_token),
            expires_at=utcnow() - timedelta(minutes=1),  # already expired
        )
        await typed.commit()

    response = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": raw_token, "new_password": NEW_PASSWORD},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_token"
