"""Request ID correlation tests (log-injection safe)."""

import re

from httpx import AsyncClient

_UUID_HEX = re.compile(r"^[a-f0-9]{32}$")


async def test_request_id_generated_when_missing(client: AsyncClient) -> None:
    response = await client.get("/health")
    request_id = response.headers["x-request-id"]
    assert _UUID_HEX.fullmatch(request_id)


async def test_request_id_reused_when_valid(client: AsyncClient) -> None:
    response = await client.get("/health", headers={"X-Request-ID": "abc123XYZ_-."})
    assert response.headers["x-request-id"] == "abc123XYZ_-."


async def test_untrusted_request_id_is_replaced(client: AsyncClient) -> None:
    # Attack-style header: whitespace and control characters would poison logs.
    malicious = "id with spaces\ninjected-log-line"
    response = await client.get(
        "/health",
        headers={"X-Request-ID": malicious},
    )
    request_id = response.headers["x-request-id"]
    assert request_id != malicious
    assert _UUID_HEX.fullmatch(request_id)


async def test_error_responses_carry_request_id(client: AsyncClient) -> None:
    response = await client.get("/does-not-exist")
    body = response.json()
    assert body["request_id"] == response.headers["x-request-id"]
