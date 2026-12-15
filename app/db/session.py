"""Async database engine, session factory, and the request-scoped dependency.

Transaction policy (one transaction per request):
- `get_db` yields a session, commits when the request succeeds, and rolls
  back when an exception propagates.
- Repositories and services only `flush()`; they never commit or roll back.
"""

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import get_settings

settings = get_settings()


def _create_engine() -> AsyncEngine:
    kwargs: dict[str, object] = {"echo": settings.db_echo}
    if settings.database_url.startswith("sqlite"):
        # SQLite (tests) does not support server-side pool tuning.
        return create_async_engine(settings.database_url, **kwargs)
    # MySQL: verify connections before use and recycle them before server-side
    # timeouts (e.g. wait_timeout) can hand back dead connections.
    kwargs.update(
        pool_pre_ping=True,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_recycle=settings.db_pool_recycle_seconds,
    )
    return create_async_engine(settings.database_url, **kwargs)


engine = _create_engine()

SessionFactory = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


async def get_db() -> AsyncIterator[AsyncSession]:
    """Session scoped to the request handler.

    `scope="function"` runs the commit after the response data is generated
    but before it is sent, so failed requests roll back before the client sees
    a success status. Security bookkeeping that must survive a failure commits
    explicitly inside the service.
    """
    async with SessionFactory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


DBSession = Annotated[AsyncSession, Depends(get_db, scope="function")]
