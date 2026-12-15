"""CORS allowlist tests.

The API sends credentials (cookies), so only explicitly allowed origins may
cross-origin access it. A wildcard must never be echoed.
"""

from httpx import AsyncClient

_ALLOWED = "http://localhost:3000"
_DISALLOWED = "http://evil.example"


async def test_preflight_from_allowed_origin(client: AsyncClient) -> None:
    response = await client.options(
        "/health",
        headers={
            "Origin": _ALLOWED,
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == _ALLOWED
    assert response.headers["access-control-allow-credentials"] == "true"


async def test_preflight_from_disallowed_origin_gets_no_grant(
    client: AsyncClient,
) -> None:
    response = await client.options(
        "/health",
        headers={
            "Origin": _DISALLOWED,
            "Access-Control-Request-Method": "GET",
        },
    )
    assert "access-control-allow-origin" not in response.headers


async def test_simple_request_from_allowed_origin_is_allowed(
    client: AsyncClient,
) -> None:
    response = await client.get("/health", headers={"Origin": _ALLOWED})
    assert response.headers["access-control-allow-origin"] == _ALLOWED


async def test_simple_request_from_disallowed_origin_has_no_cors_grant(
    client: AsyncClient,
) -> None:
    response = await client.get("/health", headers={"Origin": _DISALLOWED})
    assert "access-control-allow-origin" not in response.headers
