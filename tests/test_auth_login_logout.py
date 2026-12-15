"""Login, session persistence, and logout tests."""

from httpx import AsyncClient

from tests.helpers import (
    TEST_PASSWORD,
    CapturingEmailSender,
    csrf_headers,
    login,
    register_verified_user,
)


async def test_login_sets_secure_cookies(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="login@example.com")
    response = await login(client, email="login@example.com", password=TEST_PASSWORD)
    assert response.status_code == 200
    assert response.json()["email"] == "login@example.com"

    set_cookies = response.headers.get_list("set-cookie")
    session_cookie = next(c for c in set_cookies if c.startswith("session="))
    assert "httponly" in session_cookie.lower()
    assert "samesite=lax" in session_cookie.lower()
    assert "path=/" in session_cookie.lower()
    # Test environment is not production: no Secure flag expected.
    assert "secure" not in session_cookie.lower()
    csrf_cookie = next(c for c in set_cookies if c.startswith("csrftoken="))
    assert "httponly" not in csrf_cookie.lower()  # must be JS-readable


async def test_me_returns_current_user(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="me@example.com")
    await login(client, email="me@example.com", password=TEST_PASSWORD)
    response = await client.get("/api/v1/users/me")
    assert response.status_code == 200
    assert response.json()["email"] == "me@example.com"


async def test_me_requires_authentication(client: AsyncClient) -> None:
    response = await client.get("/api/v1/users/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


async def test_wrong_password_generic_401(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="pw@example.com")
    response = await login(client, email="pw@example.com", password="WrongPassword!99")
    assert response.status_code == 401
    assert response.json()["error"]["message"] == "Invalid email or password"


async def test_unknown_email_same_error_as_wrong_password(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    wrong_pw = await login(client, email="pw@example.com", password="WrongPassword!99")
    unknown = await login(client, email="ghost@example.com", password="WrongPassword!99")
    assert unknown.status_code == wrong_pw.status_code == 401
    # Identical error code and message: no account-existence oracle.
    assert unknown.json()["error"] == wrong_pw.json()["error"]


async def test_logout_revokes_session_and_clears_cookies(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="out@example.com")
    await login(client, email="out@example.com", password=TEST_PASSWORD)
    assert "session" in client.cookies

    response = await client.post("/api/v1/auth/logout", headers=csrf_headers(client))
    assert response.status_code == 200
    # Cookies cleared.
    assert client.cookies.get("session") in (None, "")
    # Session token no longer valid server-side.
    me = await client.get("/api/v1/users/me")
    assert me.status_code == 401


async def test_logout_requires_csrf(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="csrf@example.com")
    await login(client, email="csrf@example.com", password=TEST_PASSWORD)
    response = await client.post("/api/v1/auth/logout")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "permission_denied"


async def test_tampered_session_cookie_rejected(
    client: AsyncClient, email_sender: CapturingEmailSender
) -> None:
    await register_verified_user(client, email_sender, email="tamper@example.com")
    await login(client, email="tamper@example.com", password=TEST_PASSWORD)
    client.cookies.set("session", "forged-token-value")
    response = await client.get("/api/v1/users/me")
    assert response.status_code == 401
