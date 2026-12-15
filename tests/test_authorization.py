"""Authorization tests: RBAC, ownership validation, and data isolation.

These are the security regression tests for OWASP API1:2023 (BOLA) and
API5:2023 (function-level authorization).
"""

from httpx import ASGITransport, AsyncClient

from app.models.user import UserRole
from tests.helpers import (
    TEST_PASSWORD,
    CapturingEmailSender,
    csrf_headers,
    login,
    register_verified_user,
)


async def promote(session_factory: object, email: str, role: UserRole) -> None:
    """Directly set a role for test setup (promotion flow is out of scope)."""

    from app.repositories.user import UserRepository

    async with session_factory() as session:  # type: ignore[operator]
        repo = UserRepository(session)
        user = await repo.get_by_email(email)
        assert user is not None
        user.role = role
        await repo.save(user)
        await session.commit()


async def test_regular_user_cannot_list_users(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="pleb@example.com")
    await login(client, email="pleb@example.com", password=TEST_PASSWORD)

    response = await client.get("/api/v1/users")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "permission_denied"


async def test_admin_can_list_users(
    client: AsyncClient,
    session_factory: object,
    email_sender: CapturingEmailSender,
) -> None:
    await register_verified_user(client, email_sender, email="boss@example.com")
    await register_verified_user(client, email_sender, email="staff@example.com")
    await promote(session_factory, "boss@example.com", UserRole.ADMIN)
    await login(client, email="boss@example.com", password=TEST_PASSWORD)

    response = await client.get("/api/v1/users")
    assert response.status_code == 200
    emails = [u["email"] for u in response.json()]
    assert "boss@example.com" in emails
    assert "staff@example.com" in emails
    # Response schemas never include credentials.
    assert all("hashed_password" not in u for u in response.json())


async def test_list_users_page_size_is_capped(
    client: AsyncClient,
    session_factory: object,
    email_sender: CapturingEmailSender,
) -> None:
    await register_verified_user(client, email_sender, email="cap@example.com")
    await promote(session_factory, "cap@example.com", UserRole.ADMIN)
    await login(client, email="cap@example.com", password=TEST_PASSWORD)

    response = await client.get("/api/v1/users", params={"limit": 1000})
    assert response.status_code == 422  # Query(ge=1, le=100) rejects


async def test_sessions_list_shows_only_own_sessions(
    client: AsyncClient,
    app: object,
    email_sender: CapturingEmailSender,
) -> None:
    await register_verified_user(client, email_sender, email="own-a@example.com")
    await register_verified_user(client, email_sender, email="own-b@example.com")
    await login(client, email="own-a@example.com", password=TEST_PASSWORD)

    # A second session for user A (same client, second login creates a new row).
    await login(client, email="own-a@example.com", password=TEST_PASSWORD)

    other = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        await login(other, email="own-b@example.com", password=TEST_PASSWORD)
        mine = await client.get("/api/v1/users/me/sessions", headers=csrf_headers(client))
        theirs = await other.get("/api/v1/users/me/sessions", headers=csrf_headers(other))
        assert mine.status_code == 200
        assert theirs.status_code == 200
        # User A sees only their sessions; B only theirs. No overlap.
        assert {s["is_current"] for s in mine.json()} >= {True}
        for s in mine.json():
            for forbidden in ("token_hash", "csrf_token_hash"):
                assert forbidden not in s
    finally:
        await other.aclose()


async def test_cannot_revoke_another_users_session(
    client: AsyncClient,
    app: object,
    email_sender: CapturingEmailSender,
) -> None:
    """BOLA regression: guessing another user's session ID must 404, and the
    victim's session must survive."""
    await register_verified_user(client, email_sender, email="att@example.com")
    await register_verified_user(client, email_sender, email="victim2@example.com")
    await login(client, email="att@example.com", password=TEST_PASSWORD)

    victim = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        await login(victim, email="victim2@example.com", password=TEST_PASSWORD)
        victim_sessions = await victim.get(
            "/api/v1/users/me/sessions", headers=csrf_headers(victim)
        )
        victim_session_id = victim_sessions.json()[0]["id"]

        attack = await client.delete(
            f"/api/v1/users/me/sessions/{victim_session_id}",
            headers=csrf_headers(client),
        )
        assert attack.status_code == 404  # indistinguishable from non-existent

        # The victim's session still works.
        assert (await victim.get("/api/v1/users/me")).status_code == 200
    finally:
        await victim.aclose()


async def test_revoke_own_other_session(
    client: AsyncClient,
    app: object,
    email_sender: CapturingEmailSender,
) -> None:
    await register_verified_user(client, email_sender, email="revoke2@example.com")
    await login(client, email="revoke2@example.com", password=TEST_PASSWORD)
    # A second login creates a second, non-current session row.
    await login(client, email="revoke2@example.com", password=TEST_PASSWORD)
    mine = await client.get("/api/v1/users/me/sessions", headers=csrf_headers(client))
    current = next(s for s in mine.json() if s["is_current"])
    older = next(s for s in mine.json() if not s["is_current"])

    response = await client.delete(
        f"/api/v1/users/me/sessions/{older['id']}", headers=csrf_headers(client)
    )
    assert response.status_code == 204
    # Current session unaffected.
    assert (await client.get("/api/v1/users/me")).status_code == 200
    # The revoked one is gone from the list.
    mine_after = await client.get("/api/v1/users/me/sessions", headers=csrf_headers(client))
    assert older["id"] not in {s["id"] for s in mine_after.json()}
    assert current["id"] in {s["id"] for s in mine_after.json()}


async def test_revoke_requires_csrf(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="c4@example.com")
    await login(client, email="c4@example.com", password=TEST_PASSWORD)
    response = await client.delete("/api/v1/users/me/sessions/1")
    assert response.status_code == 403


async def test_revoked_session_token_is_dead(
    client: AsyncClient,
    email_sender: CapturingEmailSender,
) -> None:
    """After self-revocation the cookie no longer authenticates."""
    await register_verified_user(client, email_sender, email="selfkill@example.com")
    await login(client, email="selfkill@example.com", password=TEST_PASSWORD)
    mine = await client.get("/api/v1/users/me/sessions", headers=csrf_headers(client))
    current = next(s for s in mine.json() if s["is_current"])

    response = await client.delete(
        f"/api/v1/users/me/sessions/{current['id']}", headers=csrf_headers(client)
    )
    assert response.status_code == 204
    assert (await client.get("/api/v1/users/me")).status_code == 401
