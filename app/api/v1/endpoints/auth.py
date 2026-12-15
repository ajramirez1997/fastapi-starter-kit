"""Authentication endpoints.

Cookie/CSRF behavior:
- login and register SET the session + CSRF cookies.
- state-changing endpoints with an active session (logout, change password)
  require the X-CSRF-Token header (`CSRFProtected`).
- login/register/reset flows are rate limited per client IP.
"""

from fastapi import APIRouter, Request, Response, status

from app.api.docs import common_error_responses
from app.core.config import get_settings
from app.core.cookies import clear_auth_cookies, set_auth_cookies
from app.core.logging import get_logger
from app.core.rate_limit import client_ip, rate_limit
from app.dependencies.auth import CSRFProtected
from app.dependencies.services import AuthServiceDep
from app.schemas.auth import (
    EmailVerifyRequest,
    ForgotPasswordRequest,
    LoginRequest,
    MessageResponse,
    PasswordChangeRequest,
    PasswordResetConfirmRequest,
    ResendVerificationRequest,
)
from app.schemas.user import UserCreate, UserPublic

logger = get_logger("app.security")
router = APIRouter(prefix="/auth", tags=["auth"])

_GENERIC = "If the request is valid, the message has been sent."


@router.post(
    "/register",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    responses=common_error_responses,
)
@rate_limit("email")
async def register(
    payload: UserCreate,
    request: Request,
    service: AuthServiceDep,
) -> MessageResponse:
    """Create an account and send a verification email.

    The response is identical whether or not the email already exists, so the
    endpoint cannot be used to enumerate accounts. If the account exists, the
    owner is notified (verification re-sent, or a registration alert).
    """
    await service.register(
        email=payload.email,
        password=payload.password,
        display_name=payload.display_name,
    )
    return MessageResponse(message="Account created. Please check your email to verify.")


@router.post(
    "/login",
    response_model=UserPublic,
    responses=common_error_responses,
)
@rate_limit("auth")
async def login(
    payload: LoginRequest,
    request: Request,
    service: AuthServiceDep,
    response: Response,
) -> UserPublic:
    """Authenticate and establish the session (cookies are set)."""
    result = await service.login(
        email=payload.email,
        password=payload.password,
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    settings = get_settings()
    set_auth_cookies(
        response,
        session_token=result.session_token,
        csrf_token=result.csrf_token,
        settings=settings,
    )
    return UserPublic.model_validate(result.user)


@router.post(
    "/logout",
    response_model=MessageResponse,
    responses=common_error_responses,
)
async def logout(
    current: CSRFProtected,
    service: AuthServiceDep,
    response: Response,
) -> MessageResponse:
    """Revoke the current session and clear the cookies."""
    await service.logout(session=current.session)
    clear_auth_cookies(response, get_settings())
    return MessageResponse(message="Logged out")


@router.post(
    "/verify-email",
    response_model=MessageResponse,
    responses=common_error_responses,
)
@rate_limit("auth")
async def verify_email(
    payload: EmailVerifyRequest,
    request: Request,
    service: AuthServiceDep,
) -> MessageResponse:
    """Consume a verification token and mark the account verified."""
    await service.verify_email(token=payload.token)
    return MessageResponse(message="Email verified")


@router.post(
    "/resend-verification",
    response_model=MessageResponse,
    responses=common_error_responses,
)
@rate_limit("email")
async def resend_verification(
    payload: ResendVerificationRequest,
    request: Request,
    service: AuthServiceDep,
) -> MessageResponse:
    """Re-send the verification email; identical response either way."""
    await service.resend_verification(email=payload.email)
    return MessageResponse(message=_GENERIC)


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    responses=common_error_responses,
)
@rate_limit("email")
async def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    service: AuthServiceDep,
) -> MessageResponse:
    """Send a password-reset email; identical response either way."""
    await service.request_password_reset(email=payload.email)
    return MessageResponse(message=_GENERIC)


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    responses=common_error_responses,
)
@rate_limit("auth")
async def reset_password(
    payload: PasswordResetConfirmRequest,
    request: Request,
    service: AuthServiceDep,
) -> MessageResponse:
    """Consume a reset token, set the new password, revoke all sessions."""
    await service.reset_password(token=payload.token, new_password=payload.new_password)
    return MessageResponse(message="Password updated")


@router.post(
    "/change-password",
    response_model=MessageResponse,
    responses=common_error_responses,
)
@rate_limit("auth")
async def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    current: CSRFProtected,
    service: AuthServiceDep,
) -> MessageResponse:
    """Change password (requires the current one); revokes other sessions."""
    await service.change_password(
        user=current.user,
        session=current.session,
        current_password=payload.current_password,
        new_password=payload.new_password,
    )
    return MessageResponse(message="Password updated")
