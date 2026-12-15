"""User data isolation: cookie-jar-scoped sessions resolve to the right user."""

from httpx import ASGITransport, AsyncClient

from tests.helpers import (
    TEST_PASSWORD,
    CapturingEmailSender,
    login,
    register_verified_user,
)


async def test_sessions_are_isolated_per_client(
    client: AsyncClient,
    app: object,
    email_sender: CapturingEmailSender,
) -> None:
    await register_verified_user(client, email_sender, email="alice@example.com")
    await register_verified_user(client, email_sender, email="bob@example.com")
    await login(client, email="alice@example.com", password=TEST_PASSWORD)

    bob = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        await login(bob, email="bob@example.com", password=TEST_PASSWORD)

        alice_me = (await client.get("/api/v1/users/me")).json()
        bob_me = (await bob.get("/api/v1/users/me")).json()

        assert alice_me["email"] == "alice@example.com"
        assert bob_me["email"] == "bob@example.com"
        assert alice_me["id"] != bob_me["id"]
    finally:
        await bob.aclose()


async def test_other_users_session_cookie_grants_nothing(
    client: AsyncClient,
    app: object,
    email_sender: CapturingEmailSender,
) -> None:
    """A session cookie value reused verbatim works only for its own session —
    and once revoked server-side, never again."""
    await register_verified_user(client, email_sender, email="victim@example.com")
    await login(client, email="victim@example.com", password=TEST_PASSWORD)
    stolen_session = client.cookies.get("session")
    assert stolen_session

    # Victim logs out: the token is deleted server-side.
    from tests.helpers import csrf_headers

    await client.post("/api/v1/auth/logout", headers=csrf_headers(client))

    # A stolen copy of the cookie is worthless after revocation.
    attacker = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        attacker.cookies.set("session", stolen_session)
        assert (await attacker.get("/api/v1/users/me")).status_code == 401
    finally:
        await attacker.aclose()
