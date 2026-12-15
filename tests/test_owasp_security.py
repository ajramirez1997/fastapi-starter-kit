"""OWASP API Security Top 10 security regression tests (Phase 8).

Covers: mass assignment (API3), global resource-consumption limits (API4),
session hygiene (API2), and cache/transport hardening (API8).
"""

from datetime import UTC, timedelta

from httpx import AsyncClient

from tests.helpers import (
    TEST_PASSWORD,
    CapturingEmailSender,
    csrf_headers,
    login,
    register_verified_user,
)

NEW_PASSWORD = "OwaspHardened!11"


async def test_mass_assignment_on_register_is_ignored(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    """API3: client-supplied protected fields must never reach the model."""
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "mass@example.com",
            "password": TEST_PASSWORD,
            "role": "admin",
            "is_active": True,
            "is_verified": True,
            "id": 9999,
            "hashed_password": "attacker-chosen",
            "failed_login_count": -100,
        },
    )
    assert response.status_code == 200
    assert response.json() == {"message": "Account created. Please check your email to verify."}

    # And the persisted row: verify properly, log in, re-check that no
    # client-supplied fields were honored.
    from tests.helpers import verify_user_email

    await verify_user_email(client, email_sender, email="mass@example.com")
    await login(client, email="mass@example.com", password=TEST_PASSWORD)
    me = (await client.get("/api/v1/users/me")).json()
    assert me["role"] == "user"  # not admin
    assert me["is_verified"] is True  # verification is server-controlled
    assert me["id"] != 9999


async def test_global_default_rate_limit_applies(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    """API4: endpoints without an explicit decorator are still throttled by
    the app-wide default (100/minute). Setup requests share the same per-IP
    bucket, so the 429 may start slightly before request #100."""
    await register_verified_user(client, email_sender, email="global@example.com")
    await login(client, email="global@example.com", password=TEST_PASSWORD)

    statuses: list[int] = []
    for _ in range(105):
        response = await client.get("/api/v1/users/me")
        statuses.append(response.status_code)

    assert statuses.count(200) >= 90  # most requests pass...
    assert statuses[-1] == 429  # ...then the window closes
    body = response.json()
    assert body["error"]["code"] == "rate_limited"
    assert "retry-after" in response.headers
    # Health probes keep working while the client is blocked.
    assert (await client.get("/health")).status_code == 200


async def test_health_endpoints_are_exempt_from_rate_limiting(
    client: AsyncClient,
) -> None:
    """LB probes must never be throttled, even while a client is blocked."""
    for _ in range(150):
        await client.get("/api/v1/users/me")  # exhaust the default bucket
    liveness = await client.get("/health")
    readiness = await client.get("/health/ready")
    assert liveness.status_code == 200
    assert readiness.status_code == 200


async def test_expired_sessions_cleaned_up_on_login(
    client: AsyncClient, session_factory: object, email_sender: CapturingEmailSender
) -> None:
    """API2 hygiene: login removes the user's expired sessions."""
    await register_verified_user(client, email_sender, email="hygiene@example.com")
    await login(client, email="hygiene@example.com", password=TEST_PASSWORD)

    # Age the first session past its expiry directly in the database.
    async with session_factory() as session:  # type: ignore[operator]
        from sqlalchemy import select, update

        from app.models.session import UserSession

        await session.execute(update(UserSession).values(expires_at=session_scalar_past()))
        await session.commit()
        rows = (await session.execute(select(UserSession))).scalars().all()
        assert all(r.expires_at < session_scalar_now() for r in rows)

    # New login must succeed and remove the expired rows.
    second = await login(client, email="hygiene@example.com", password=TEST_PASSWORD)
    assert second.status_code == 200

    async with session_factory() as session:  # type: ignore[operator]
        from sqlalchemy import func, select

        from app.models.session import UserSession

        count = (await session.execute(select(func.count()).select_from(UserSession))).scalar()
        assert count == 1  # only the fresh session remains


def session_scalar_past() -> object:
    from datetime import datetime

    return datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=1)


def session_scalar_now() -> object:
    from datetime import datetime

    return datetime.now(UTC).replace(tzinfo=None)


async def test_responses_are_not_cacheable(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    """API8: OWASP session management requires no-store on auth traffic."""
    await register_verified_user(client, email_sender, email="cache@example.com")
    login_response = await login(client, email="cache@example.com", password=TEST_PASSWORD)
    assert login_response.headers["cache-control"] == "no-store"
    me_response = await client.get("/api/v1/users/me")
    assert me_response.headers["cache-control"] == "no-store"


async def test_user_agent_control_characters_stripped(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="ua@example.com")
    hostile_ua = "Mozilla/5.0\x00 log-injection\x1b[31m attempt"
    response = await client.post(
        "/api/v1/auth/login",
        json={"email": "ua@example.com", "password": TEST_PASSWORD},
        headers={"User-Agent": hostile_ua},
    )
    assert response.status_code == 200

    sessions = await client.get("/api/v1/users/me/sessions", headers=csrf_headers(client))
    stored_ua = sessions.json()[0]["user_agent"]
    assert stored_ua is not None
    for char in ("\x00", "\x1b"):
        assert char not in stored_ua


async def test_change_password_flow_unchanged_for_compatibility(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    """Guard: hardening phase must not break the documented auth contract."""
    await register_verified_user(client, email_sender, email="compat@example.com")
    await login(client, email="compat@example.com", password=TEST_PASSWORD)
    response = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": TEST_PASSWORD, "new_password": NEW_PASSWORD},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200
    relogin = await login(client, email="compat@example.com", password=NEW_PASSWORD)
    assert relogin.status_code == 200
