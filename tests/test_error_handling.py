"""Centralized error handling: standardized envelope, no information leaks."""

from httpx import AsyncClient
from pydantic import BaseModel

from app.core.exceptions import NotFoundError
from app.main import create_app


async def test_unknown_route_returns_envelope_404(client: AsyncClient) -> None:
    response = await client.get("/does-not-exist")
    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "http_error"
    assert body["request_id"]


async def test_method_not_allowed_returns_envelope_405(client: AsyncClient) -> None:
    response = await client.patch("/health")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "http_error"


async def test_domain_error_maps_to_envelope() -> None:
    app = create_app()

    @app.get("/domain-error")
    async def domain_error() -> None:
        raise NotFoundError("Widget not found")

    from httpx import ASGITransport

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        response = await http.get("/domain-error")
    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "not_found"
    assert body["error"]["message"] == "Widget not found"


async def test_unhandled_exception_returns_generic_500() -> None:
    app = create_app()

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("sensitive internal detail: db=prod-admin")

    from httpx import ASGITransport

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        response = await http.get("/boom")
    assert response.status_code == 500
    body = response.json()
    assert body["error"]["code"] == "internal_error"
    assert body["error"]["message"] == "Internal server error"
    # Internal details must never leak into the response.
    assert "sensitive" not in response.text
    assert "prod-admin" not in response.text


async def test_validation_error_sanitized_and_enveloped() -> None:
    app = create_app()

    class EchoIn(BaseModel):
        name: str

    @app.post("/echo")
    async def echo(payload: EchoIn) -> EchoIn:
        return payload

    from httpx import ASGITransport

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        response = await http.post("/echo", json={"name": 123})
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "validation_error"
    details = body["error"]["details"]
    assert details[0]["loc"] == "body.name"
    # Only loc/msg/type are exposed; no input values echoed back.
    assert set(details[0].keys()) == {"loc", "msg", "type"}
    assert "123" not in response.text
