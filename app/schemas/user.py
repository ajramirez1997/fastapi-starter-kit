"""User request/response schemas."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.config import get_settings
from app.models.user import UserRole

_settings = get_settings()
_PASSWORD = Field(
    min_length=_settings.password_min_length,
    max_length=_settings.password_max_length,
)


class UserCreate(BaseModel):
    """Registration request."""

    email: EmailStr
    password: str = _PASSWORD
    display_name: str | None = Field(default=None, max_length=100)

    @field_validator("display_name")
    @classmethod
    def _strip_display_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class UserPublic(BaseModel):
    """Safe public representation; never exposes credentials or internals."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    display_name: str | None
    role: UserRole
    is_active: bool
    is_verified: bool
    created_at: datetime
