"""Rate limiting regression tests (email scope: 3/minute in tests)."""

from httpx import AsyncClient

from tests.helpers import CapturingEmailSender, register_user


async def test_forgot_password_rate_limited(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_user(client, email_sender, email="rl@example.com")

    statuses: list[int] = []
    for _ in range(4):
        response = await client.post(
            "/api/v1/auth/forgot-password", json={"email": "rl@example.com"}
        )
        statuses.append(response.status_code)

    assert statuses[:3] == [200, 200, 200]
    assert statuses[3] == 429
    body = response.json()
    assert body["error"]["code"] == "rate_limited"
    assert "retry-after" in response.headers


async def test_unknown_email_is_also_rate_limited(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    """Limits apply regardless of account existence (no oracle via timing)."""
    last = None
    for _ in range(4):
        last = await client.post(
            "/api/v1/auth/forgot-password", json={"email": "ghost@example.com"}
        )
    assert last is not None and last.status_code == 429
    assert "ghost@example.com" not in email_sender.resets
