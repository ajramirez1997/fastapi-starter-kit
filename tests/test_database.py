"""Database behavior tests: transaction scoping, security-bookkeeping
durability, and relationship cascade management."""

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.db.session import DBSession
from app.models.session import UserSession
from app.models.user import User
from app.repositories.user import UserRepository
from tests.helpers import TEST_PASSWORD, CapturingEmailSender, login, register_verified_user

_ROLLBACK_EMAIL = "rollback@example.com"


async def test_failed_request_rolls_back_business_writes(
    client: AsyncClient, app: object, session_factory: object
) -> None:
    """A request that fails after writing must leave no partial data."""

    async def fail_after_write(db: DBSession) -> None:
        await UserRepository(db).create(email=_ROLLBACK_EMAIL, hashed_password="not-a-real-hash")
        raise RuntimeError("boom")

    app.add_api_route(  # type: ignore[attr-defined]
        "/_test/rollback", fail_after_write, methods=["POST"]
    )
    response = await client.post("/_test/rollback")
    assert response.status_code == 500

    async with session_factory() as session:  # type: ignore[operator]
        result = await session.execute(select(User).where(User.email == _ROLLBACK_EMAIL))
        assert result.scalar_one_or_none() is None  # rolled back


async def test_failed_login_counter_survives_failed_request(
    client: AsyncClient, session_factory: object, email_sender: CapturingEmailSender
) -> None:
    """The one sanctioned exception: security bookkeeping commits even though
    the request ends with an error."""
    await register_verified_user(client, email_sender, email="counter@example.com")

    await client.post(
        "/api/v1/auth/login",
        json={"email": "counter@example.com", "password": "WrongPassword!99"},
    )

    async with session_factory() as session:  # type: ignore[operator]
        result = await session.execute(select(User).where(User.email == "counter@example.com"))
        user = result.scalar_one()
        assert user.failed_login_count == 1  # committed, not rolled back


async def test_relationships_load_and_cascade(
    session_factory: object, email_sender: CapturingEmailSender, client: AsyncClient
) -> None:
    """`User.sessions` resolves via selectin loading; deleting a user removes
    their sessions (ORM cascade mirroring the DB-level ON DELETE CASCADE)."""
    await register_verified_user(client, email_sender, email="rel@example.com")
    await login(client, email="rel@example.com", password=TEST_PASSWORD)

    async with session_factory() as session:  # type: ignore[operator]
        result = await session.execute(
            select(User).where(User.email == "rel@example.com").options(selectinload(User.sessions))
        )
        user = result.scalar_one()
        assert user is not None
        # Explicit selectinload: sessions loaded with a separate query.
        assert len(user.sessions) == 1
        assert isinstance(user.sessions[0], UserSession)

        session_id = user.sessions[0].id
        await session.delete(user)
        await session.commit()

        gone = await session.execute(select(UserSession).where(UserSession.id == session_id))
        assert gone.scalar_one_or_none() is None  # cascade removed the session
