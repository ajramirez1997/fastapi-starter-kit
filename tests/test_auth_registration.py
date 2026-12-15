"""Registration flow tests."""

from httpx import AsyncClient

from tests.helpers import (
    TEST_PASSWORD,
    CapturingEmailSender,
    login,
    register_user,
    verify_user_email,
)


async def test_register_creates_unverified_user(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    """Registration is enumeration-safe: identical response either way, and a
    verification email is queued."""
    response = await register_user(
        client, email_sender, email="new@example.com", display_name="New User"
    )
    assert response["message"] == "Account created. Please check your email to verify."
    # A verification email was queued.
    assert "new@example.com" in email_sender.verification
    assert email_sender.verification["new@example.com"]

    # The account exists but cannot be used until verified.
    auth = await login(client, email="new@example.com", password=TEST_PASSWORD)
    assert auth.status_code == 403
    assert auth.json()["error"]["code"] == "email_not_verified"


async def test_register_response_has_no_sensitive_fields(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    body = await register_user(client, email_sender)
    assert body == {"message": "Account created. Please check your email to verify."}


async def test_register_same_response_for_new_and_existing_email(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    """No account-existence oracle: registering an existing email returns the
    same response and alerts the owner instead."""
    first = await register_user(client, email_sender, email="dup@example.com")
    # Verify it so the second registration hits the "existing verified owner"
    # branch (which raises a registration alert rather than re-verifying).
    await verify_user_email(client, email_sender, email="dup@example.com")
    second = await register_user(client, email_sender, email="dup@example.com")
    assert first == second  # identical body either way
    # The owner was alerted that someone tried to register with their email.
    assert "dup@example.com" in email_sender.registration_alerts


async def test_register_weak_password_rejected(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "weak@example.com", "password": "short"},
    )
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "validation_error"
    assert body["error"]["details"][0]["loc"] == "body.password"


async def test_register_invalid_email_rejected(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    response = await client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": TEST_PASSWORD},
    )
    assert response.status_code == 422


async def test_login_before_verification_rejected(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_user(client, email_sender, email="unverified@example.com")
    response = await login(client, email="unverified@example.com", password=TEST_PASSWORD)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "email_not_verified"
    # No session cookies may be set on a rejected login.
    assert "session" not in response.cookies
