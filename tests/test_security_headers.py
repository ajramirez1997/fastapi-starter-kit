"""Security headers and production hardening tests."""

from httpx import AsyncClient
from pydantic import BaseModel

from app.core.config import Environment, Settings, get_settings

_DATABASE_URL = "sqlite+aiosqlite://"
_VALID_SECRET = "x" * 48


async def test_security_headers_present(client: AsyncClient) -> None:
    response = await client.get("/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "permissions-policy" in response.headers


async def test_hsts_absent_outside_production(client: AsyncClient) -> None:
    response = await client.get("/health")
    assert "strict-transport-security" not in response.headers


async def test_production_hardening() -> None:
    settings = Settings(
        secret_key=_VALID_SECRET,
        database_url=_DATABASE_URL,
        environment=Environment.PROD,
        _env_file=None,
    )
    from app.main import create_app

    app = create_app(settings)
    from httpx import ASGITransport

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        response = await http.get("/health")
        assert response.headers["strict-transport-security"] == (
            "max-age=63072000; includeSubDomains"
        )

        # Docs and OpenAPI schema are disabled in production by default.
        docs = await http.get("/docs")
        assert docs.status_code == 404
        schema = await http.get("/openapi.json")
        assert schema.status_code == 404


async def test_request_body_limit_enforced(app: object) -> None:
    """Bodies above the configured limit are rejected with 413."""
    from httpx import ASGITransport

    class UploadIn(BaseModel):
        data: str

    async def upload(payload: UploadIn) -> UploadIn:
        return payload

    app.add_api_route("/upload", upload, methods=["POST"])  # type: ignore[attr-defined]

    oversized = "x" * (get_settings().max_body_size_bytes + 1)
    transport = ASGITransport(app=app)  # type: ignore[arg-type]
    async with AsyncClient(transport=transport, base_url="http://t") as http:
        response = await http.post("/upload", json={"data": oversized})
        assert response.status_code == 413
