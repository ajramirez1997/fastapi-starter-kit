"""Test helpers: email capture and common auth flows."""

from typing import Any

from httpx import AsyncClient

TEST_PASSWORD = "CorrectHorse!42x"


class CapturingEmailSender:
    """Stand-in for the email sender that records one-time tokens."""

    def __init__(self) -> None:
        self.verification: dict[str, str] = {}
        self.resets: dict[str, str] = {}
        self.registration_alerts: dict[str, str] = {}

    async def send_verification_email(self, to: str, token: str) -> None:
        self.verification[to] = token

    async def send_password_reset_email(self, to: str, token: str) -> None:
        self.resets[to] = token

    async def send_registration_alert(self, to: str) -> None:
        self.registration_alerts[to] = to


async def register_user(
    client: AsyncClient,
    email_sender: CapturingEmailSender,
    *,
    email: str = "user@example.com",
    password: str = TEST_PASSWORD,
    display_name: str | None = None,
) -> dict[str, Any]:
    """Register and return the generic (enumeration-safe) response.

    Registration no longer echoes user data, so callers that need the user
    should verify the email and log in, then read /api/v1/users/me.
    """
    payload: dict[str, Any] = {"email": email, "password": password}
    if display_name is not None:
        payload["display_name"] = display_name
    response = await client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 200, response.text
    return response.json()


async def verify_user_email(
    client: AsyncClient,
    email_sender: CapturingEmailSender,
    *,
    email: str = "user@example.com",
) -> None:
    token = email_sender.verification[email]
    response = await client.post("/api/v1/auth/verify-email", json={"token": token})
    assert response.status_code == 200, response.text


async def register_verified_user(
    client: AsyncClient,
    email_sender: CapturingEmailSender,
    *,
    email: str = "user@example.com",
    password: str = TEST_PASSWORD,
    display_name: str | None = None,
) -> None:
    """Register and verify an account (no user body is returned by the API)."""
    await register_user(
        client, email_sender, email=email, password=password, display_name=display_name
    )
    await verify_user_email(client, email_sender, email=email)


async def login(client: AsyncClient, *, email: str, password: str) -> Any:
    return await client.post("/api/v1/auth/login", json={"email": email, "password": password})


def csrf_headers(client: AsyncClient) -> dict[str, str]:
    token = client.cookies.get("csrftoken")
    return {"X-CSRF-Token": token} if token else {}
