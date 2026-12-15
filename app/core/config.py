"""Environment-based application configuration.

All settings come from environment variables (optionally via a `.env` file in
dev). Secrets are never hardcoded and never defaulted: a missing SECRET_KEY or
DATABASE_URL fails fast at startup.
"""

from enum import StrEnum
from functools import lru_cache
from typing import Literal, Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Environment(StrEnum):
    DEV = "dev"
    TEST = "test"
    PROD = "prod"


class Settings(BaseSettings):
    """Typed application settings, resolved from the environment."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Application ---------------------------------------------------------
    app_name: str = "FastAPI Starter"
    app_version: str = "0.1.0"
    environment: Environment = Environment.PROD
    debug: bool = False
    api_v1_prefix: str = "/api/v1"

    # --- Security ------------------------------------------------------------
    secret_key: str = Field(min_length=32, max_length=4096)
    # Reserved master secret (cookie signing, future JWT fallback, etc.).
    # Not used by the current cookie-session implementation; kept required so it
    # is rotated deliberately rather than forgotten.
    session_cookie_name: str = "session"
    csrf_cookie_name: str = "csrftoken"
    session_ttl_minutes: int = Field(default=60 * 24 * 7, ge=1)  # 7 days
    verification_token_ttl_minutes: int = Field(default=60 * 24, ge=1)  # 24 h
    reset_token_ttl_minutes: int = Field(default=30, ge=1)
    max_failed_logins: int = Field(default=5, ge=1)
    lockout_minutes: int = Field(default=15, ge=1)
    # NIST SP 800-63B: 15 characters when a password is the sole authentication factor.
    password_min_length: int = Field(default=15, ge=8)
    password_max_length: int = Field(default=128, ge=32)
    # None = auto: enabled in dev/test, disabled in prod.
    docs_enabled: bool | None = None

    # --- CORS ----------------------------------------------------------------
    # Explicit browser origins only. Never configure ["*"] together with
    # credentials: Starlette would then echo any request Origin.
    cors_origins: list[str] = Field(default_factory=list)

    # --- Database ------------------------------------------------------------
    database_url: str
    db_pool_size: int = Field(default=10, ge=1)
    db_max_overflow: int = Field(default=20, ge=0)
    db_pool_recycle_seconds: int = Field(default=1800, ge=1)
    db_echo: bool = False

    # --- HTTP ----------------------------------------------------------------
    max_body_size_bytes: int = Field(default=1_048_576, ge=1)  # 1 MiB

    # --- Rate limiting -------------------------------------------------------
    rate_limit_enabled: bool = True
    rate_limit_default: str = "100/minute"
    rate_limit_auth: str = "5/minute"
    rate_limit_email: str = "3/minute"  # register / resend / forgot-password
    # Number of trusted reverse proxies in front of the app. Client IPs are
    # taken from X-Forwarded-For only when this is > 0, so the header cannot
    # be spoofed to bypass rate limits on direct exposure.
    trusted_proxies: int = Field(default=0, ge=0)

    # --- Logging -------------------------------------------------------------
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    # None = auto: JSON in prod, human-readable console otherwise.
    log_json: bool | None = None

    # --- Derived properties ----------------------------------------------------
    @property
    def is_prod(self) -> bool:
        return self.environment is Environment.PROD

    @property
    def cookie_secure(self) -> bool:
        """Auth cookies get the Secure flag unless running plain-HTTP dev."""
        return self.is_prod

    @property
    def docs_enabled_resolved(self) -> bool:
        return self.docs_enabled if self.docs_enabled is not None else not self.is_prod

    @property
    def log_json_resolved(self) -> bool:
        return self.log_json if self.log_json is not None else self.is_prod

    @model_validator(mode="after")
    def _validate_environment(self) -> Self:
        if self.is_prod and self.debug:
            raise ValueError("DEBUG must be false when ENVIRONMENT=prod")
        # This template always sends credentials, so a wildcard origin would
        # let any site make credentialed requests. Reject it outright.
        if "*" in self.cors_origins:
            raise ValueError("CORS_ORIGINS must be an explicit origin list; '*' is not allowed")
        if self.password_min_length > self.password_max_length:
            raise ValueError("password_min_length must not exceed password_max_length")
        return self


@lru_cache
def get_settings() -> Settings:
    """Cached settings accessor; import-time engine creation uses this."""
    return Settings()  # type: ignore[call-arg] # populated from the environment
