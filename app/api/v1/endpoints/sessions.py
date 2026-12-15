"""Session management endpoints (ownership-scoped).

Every query is filtered by the authenticated user's ID; object access never
trusts a client-supplied identifier to imply ownership (OWASP BOLA / IDOR).
Revoking a session the caller does not own returns 404, exactly like a
non-existent one, so ownership and existence are indistinguishable.
"""

from fastapi import APIRouter, Depends, Response, status

from app.api.docs import common_error_responses
from app.core.config import get_settings
from app.core.cookies import clear_auth_cookies
from app.core.exceptions import NotFoundError
from app.dependencies.auth import CSRFProtected, get_current_user
from app.dependencies.repositories import SessionRepositoryDep
from app.schemas.auth import SessionPublic

router = APIRouter(
    prefix="/users/me/sessions",
    tags=["sessions"],
    dependencies=[Depends(get_current_user)],
)


@router.get("", response_model=list[SessionPublic])
async def list_my_sessions(
    current: CSRFProtected,
    sessions: SessionRepositoryDep,
) -> list[SessionPublic]:
    """List the authenticated user's active sessions."""
    records = await sessions.list_for_user(current.user.id)
    return [
        SessionPublic(
            id=record.id,
            created_at=record.created_at,
            expires_at=record.expires_at,
            ip_address=record.ip_address,
            user_agent=record.user_agent,
            is_current=record.id == current.session.id,
        )
        for record in records
    ]


@router.delete(
    "/{session_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=common_error_responses,
)
async def revoke_my_session(
    session_id: int,
    current: CSRFProtected,
    sessions: SessionRepositoryDep,
    response: Response,
) -> None:
    """Revoke one of the authenticated user's own sessions."""
    record = await sessions.get_by_id(session_id)
    if record is None or record.user_id != current.user.id:
        # Same response for "not yours" and "does not exist".
        raise NotFoundError("Session not found")
    await sessions.delete(record)
    if record.id == current.session.id:
        # Self-revocation behaves like logout: clear the cookies too.
        clear_auth_cookies(response, get_settings())
