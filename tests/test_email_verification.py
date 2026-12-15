"""Email verification flow tests."""

from httpx import AsyncClient

from tests.helpers import (
    TEST_PASSWORD,
    CapturingEmailSender,
    login,
    register_user,
)


async def test_verify_email_enables_login(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_user(client, email_sender, email="verify@example.com")
    token = email_sender.verification["verify@example.com"]

    response = await client.post("/api/v1/auth/verify-email", json={"token": token})
    assert response.status_code == 200

    login_response = await login(client, email="verify@example.com", password=TEST_PASSWORD)
    assert login_response.status_code == 200


async def test_invalid_token_rejected(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_user(client, email_sender, email="v2@example.com")
    response = await client.post(
        "/api/v1/auth/verify-email", json={"token": "not-a-real-token-value"}
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_token"


async def test_token_is_single_use(client: AsyncClient, email_sender: CapturingEmailSender) -> None:
    await register_user(client, email_sender, email="single@example.com")
    token = email_sender.verification["single@example.com"]

    first = await client.post("/api/v1/auth/verify-email", json={"token": token})
    assert first.status_code == 200

    second = await client.post("/api/v1/auth/verify-email", json={"token": token})
    assert second.status_code == 400  # reuse must fail


async def test_resend_issues_new_token_and_is_silent_for_others(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_user(client, email_sender, email="resend@example.com")
    first_token = email_sender.verification["resend@example.com"]

    response = await client.post(
        "/api/v1/auth/resend-verification", json={"email": "resend@example.com"}
    )
    assert response.status_code == 200
    second_token = email_sender.verification["resend@example.com"]
    assert second_token != first_token

    # Unknown email: identical generic response, no email sent.
    response = await client.post(
        "/api/v1/auth/resend-verification", json={"email": "ghost@example.com"}
    )
    assert response.status_code == 200
    assert "ghost@example.com" not in email_sender.verification

    # The latest token works.
    verify = await client.post("/api/v1/auth/verify-email", json={"token": second_token})
    assert verify.status_code == 200
