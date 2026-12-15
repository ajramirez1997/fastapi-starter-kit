"""Password change tests (authenticated + CSRF protected)."""

from httpx import ASGITransport, AsyncClient

from tests.helpers import (
    TEST_PASSWORD,
    CapturingEmailSender,
    csrf_headers,
    login,
    register_verified_user,
)

NEW_PASSWORD = "BrandNewPass!88q"


async def test_change_password_flow(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="change@example.com")
    await login(client, email="change@example.com", password=TEST_PASSWORD)

    response = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200

    old_login = await login(client, email="change@example.com", password=TEST_PASSWORD)
    assert old_login.status_code == 401
    new_login = await login(client, email="change@example.com", password=NEW_PASSWORD)
    assert new_login.status_code == 200


async def test_change_password_requires_current_password(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="cur@example.com")
    await login(client, email="cur@example.com", password=TEST_PASSWORD)

    response = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "NotMyPassword!12", "new_password": NEW_PASSWORD},
        headers=csrf_headers(client),
    )
    assert response.status_code == 401

    # The password was not changed.
    still_old = await login(client, email="cur@example.com", password=TEST_PASSWORD)
    assert still_old.status_code == 200


async def test_change_password_revokes_other_sessions_only(
    client: AsyncClient,
    app: object,
    email_sender: CapturingEmailSender,
) -> None:
    """Two logged-in clients; changing the password kills only the other one."""
    await register_verified_user(client, email_sender, email="multi@example.com")
    await login(client, email="multi@example.com", password=TEST_PASSWORD)

    # Second, independent session (separate cookie jar).
    other_client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        second_login = await login(other_client, email="multi@example.com", password=TEST_PASSWORD)
        assert second_login.status_code == 200
        assert (await other_client.get("/api/v1/users/me")).status_code == 200

        change = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD},
            headers=csrf_headers(client),
        )
        assert change.status_code == 200

        # Other session revoked...
        assert (await other_client.get("/api/v1/users/me")).status_code == 401
        # ...current session still alive.
        assert (await client.get("/api/v1/users/me")).status_code == 200
    finally:
        await other_client.aclose()
