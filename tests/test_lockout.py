"""Progressive login lockout tests."""

import logging

from httpx import AsyncClient

from tests.helpers import TEST_PASSWORD, CapturingEmailSender, register_verified_user


async def test_lockout_after_consecutive_failures(
    client: AsyncClient,
    email_sender: CapturingEmailSender,
    caplog: object,
) -> None:
    await register_verified_user(client, email_sender, email="lock@example.com")

    # Five consecutive wrong passwords...
    for _ in range(5):
        response = await client.post(
            "/api/v1/auth/login",
            json={"email": "lock@example.com", "password": "BadPassword!11"},
        )
        assert response.status_code == 401

    # ...then even the CORRECT password is rejected with the same generic
    # error (silent lockout: no account-state disclosure).
    with caplog.at_level(logging.WARNING, logger="app.security"):
        locked = await client.post(
            "/api/v1/auth/login",
            json={"email": "lock@example.com", "password": TEST_PASSWORD},
        )
    assert locked.status_code == 401
    assert locked.json()["error"]["message"] == "Invalid email or password"

    # Security event logged.
    events = [r for r in caplog.records if getattr(r, "event", None) == "account_locked"]
    assert events, "expected an account_locked security event"


async def test_failed_counter_resets_on_success(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="count@example.com")

    for _ in range(4):  # just below the threshold of 5
        await client.post(
            "/api/v1/auth/login",
            json={"email": "count@example.com", "password": "BadPassword!11"},
        )

    ok = await client.post(
        "/api/v1/auth/login",
        json={"email": "count@example.com", "password": TEST_PASSWORD},
    )
    assert ok.status_code == 200

    # Counter was reset: four more failures must not lock the account.
    for _ in range(4):
        response = await client.post(
            "/api/v1/auth/login",
            json={"email": "count@example.com", "password": "BadPassword!11"},
        )
        assert response.status_code == 401

    still_ok = await client.post(
        "/api/v1/auth/login",
        json={"email": "count@example.com", "password": TEST_PASSWORD},
    )
    assert still_ok.status_code == 200
