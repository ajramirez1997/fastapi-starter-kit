"""Shared test fixtures.

Environment defaults are set BEFORE importing `app` modules, because
`app.core.config` and `app.db.session` read settings at import time.

The test database is in-memory SQLite with `StaticPool` (a single shared
connection) so `create_all` schema is visible to every session in the test.
"""

import os
from collections.abc import AsyncIterator

os.environ.setdefault("ENVIRONMENT", "test")
# Test-only value; length satisfies the >= 32 requirement.
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-0123456789abcdef0123456789abcdef")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite://")
os.environ.setdefault("CORS_ORIGINS", '["http://localhost:3000"]')
# High enough that lockout tests can exceed the 5-attempt threshold without
# tripping the per-IP limiter; rate-limit behavior is tested via the tighter
# email scope (3/minute).
os.environ.setdefault("RATE_LIMIT_AUTH", "100/minute")

import contextlib

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.core.rate_limit import limiter
from app.db.base import Base
from app.db.session import get_db
from app.dependencies.services import get_email_sender
from app.main import create_app
from tests.helpers import CapturingEmailSender

# In-memory SQLite by default; point TEST_DATABASE_URL at a real MySQL (or a
# file-based DB) to run the suite against it:
#   TEST_DATABASE_URL=mysql+asyncmy://user:pass@127.0.0.1:3306/fastapi_test
_TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "sqlite+aiosqlite://")


@pytest.fixture
async def test_engine() -> AsyncIterator[object]:
    kwargs: dict[str, object] = {}
    if _TEST_DATABASE_URL.startswith("sqlite"):
        # Single shared in-memory connection so the schema is visible to
        # every session in the test.
        kwargs["poolclass"] = StaticPool
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_async_engine(_TEST_DATABASE_URL, **kwargs)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.fixture
async def session_factory(
    test_engine: object,
) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)  # type: ignore[arg-type]


@pytest.fixture
def app(session_factory: async_sessionmaker[AsyncSession]) -> object:
    """Fresh FastAPI app with the test database wired in."""
    application = create_app()

    async def override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    application.dependency_overrides[get_db] = override_get_db  # type: ignore[attr-defined]
    return application


@pytest.fixture
def email_sender(app: object) -> CapturingEmailSender:
    """Capture outbound auth emails so tests can read one-time tokens."""
    sender = CapturingEmailSender()
    app.dependency_overrides[get_email_sender] = lambda: sender  # type: ignore[attr-defined]
    return sender


@pytest.fixture(autouse=True)
def _reset_rate_limiter() -> object:
    """In-memory limiter state must not leak between tests."""
    yield
    storage = getattr(limiter, "_storage", None)
    if storage is not None:
        with contextlib.suppress(Exception):  # storage backends vary
            storage.reset()


@pytest.fixture
async def client(app: object) -> AsyncIterator[AsyncClient]:
    """HTTP client against the fresh app."""
    transport = ASGITransport(app=app)  # type: ignore[arg-type]
    async with AsyncClient(transport=transport, base_url="http://test") as http:
        yield http
