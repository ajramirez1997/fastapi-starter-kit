"""CSRF protection tests: double-submit token bound to the session."""

from httpx import ASGITransport, AsyncClient

from tests.helpers import (
    TEST_PASSWORD,
    CapturingEmailSender,
    csrf_headers,
    login,
    register_verified_user,
)

NEW_PASSWORD = "CsrfSafePass!55w"


async def test_missing_csrf_header_rejected(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="c1@example.com")
    await login(client, email="c1@example.com", password=TEST_PASSWORD)

    response = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "permission_denied"


async def test_mismatched_csrf_header_rejected(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="c2@example.com")
    await login(client, email="c2@example.com", password=TEST_PASSWORD)

    response = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD},
        headers={"X-CSRF-Token": "attacker-guessed-value"},
    )
    assert response.status_code == 403


async def test_csrf_token_bound_to_session(
    client: AsyncClient,
    app: object,
    email_sender: CapturingEmailSender,
) -> None:
    """A CSRF token from another session must not validate (cookie tossing)."""
    await register_verified_user(client, email_sender, email="bind-a@example.com")
    await register_verified_user(client, email_sender, email="bind-b@example.com")
    await login(client, email="bind-a@example.com", password=TEST_PASSWORD)

    other = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        await login(other, email="bind-b@example.com", password=TEST_PASSWORD)
        foreign_csrf = other.cookies.get("csrftoken", "")
        assert foreign_csrf

        response = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD},
            headers={"X-CSRF-Token": foreign_csrf},
        )
        assert response.status_code == 403
    finally:
        await other.aclose()


async def test_valid_csrf_header_accepted(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="c3@example.com")
    await login(client, email="c3@example.com", password=TEST_PASSWORD)

    response = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200
