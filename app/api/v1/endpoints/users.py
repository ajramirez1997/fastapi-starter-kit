"""User endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.api.docs import common_error_responses
from app.dependencies.auth import AdminUser, CurrentUser, get_current_user
from app.dependencies.repositories import UserRepositoryDep
from app.schemas.user import UserPublic

# Every route on this router requires an authenticated session; the per-endpoint
# `CurrentUser` parameter reuses the cached dependency result.
router = APIRouter(prefix="/users", tags=["users"], dependencies=[Depends(get_current_user)])

# Hard cap on page size (OWASP: unrestricted resource consumption).
_PAGE_SIZE_CAP = 100


@router.get("/me", response_model=UserPublic, responses=common_error_responses)
async def read_current_user(current: CurrentUser) -> UserPublic:
    """Return the authenticated user's profile."""
    return UserPublic.model_validate(current.user)


@router.get(
    "",
    response_model=list[UserPublic],
    responses=common_error_responses,
)
async def list_users(
    _admin: AdminUser,
    users: UserRepositoryDep,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=_PAGE_SIZE_CAP)] = 20,
) -> list[UserPublic]:
    """List all users. Admin role required (RBAC)."""
    return [
        UserPublic.model_validate(user)
        for user in await users.list_users(offset=offset, limit=limit)
    ]
