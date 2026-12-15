"""Authentication request/response schemas."""

from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

from app.core.config import get_settings

_settings = get_settings()
_PASSWORD = Field(
    min_length=_settings.password_min_length,
    max_length=_settings.password_max_length,
)
_TOKEN = Field(min_length=16, max_length=256)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class EmailVerifyRequest(BaseModel):
    token: str = _TOKEN


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    token: str = _TOKEN
    new_password: str = _PASSWORD


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = _PASSWORD


class MessageResponse(BaseModel):
    """Generic flow response; messages are deliberately non-revealing."""

    message: str


class SessionPublic(BaseModel):
    """A user's own session; token hashes are never exposed."""

    id: int
    created_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None
    is_current: bool
