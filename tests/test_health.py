"""Health endpoint contract tests."""

from collections.abc import AsyncIterator

from httpx import AsyncClient
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.db.session import get_db


async def test_liveness_returns_ok(client: AsyncClient) -> None:
    response = await client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["version"] == get_settings().app_version


async def test_readiness_returns_ok_with_database(client: AsyncClient) -> None:
    response = await client.get("/health/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


async def test_readiness_is_503_when_database_is_down(
    client: AsyncClient,
    app: object,
) -> None:
    """A session whose queries fail must yield a 503, with no error details."""

    class FailingSession:
        async def execute(self, *args: object, **kwargs: object) -> object:
            raise SQLAlchemyError("connection refused: db-host unreachable")

    async def broken_db() -> AsyncIterator[FailingSession]:
        yield FailingSession()

    app.dependency_overrides[get_db] = broken_db  # type: ignore[attr-defined]
    response = await client.get("/health/ready")
    assert response.status_code == 503
    body = response.json()
    assert body["error"]["code"] == "service_unavailable"
    # The underlying error must not leak to the client.
    assert "unreachable" not in response.text
    assert "db-host" not in response.text
