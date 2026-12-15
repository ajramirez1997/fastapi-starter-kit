"""Application factory and entrypoint.

Composition order matters: exception handlers are registered on the app,
middleware runs last-added-first (security headers wrap the request ID
middleware's response, so headers land on every response including errors).

Run with the official FastAPI CLI (entrypoint configured in pyproject.toml):
    uv run fastapi dev      # development
    uv run fastapi run      # production
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
from app.api.v1.router import api_router
from app.core.config import Settings, get_settings
from app.core.exception_handlers import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.rate_limit import limiter
from app.db.session import engine
from app.middleware.default_rate_limit import DefaultRateLimitMiddleware
from app.middleware.error_handling import ErrorHandlingMiddleware
from app.middleware.request_context import RequestContextMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware

logger = get_logger(__name__)

# Allowed cross-origin methods/headers are explicit rather than ["*"] so the
# API surface stays deliberate and auditable.
_CORS_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_CORS_HEADERS = ("Authorization", "Content-Type", "X-Request-ID", "X-CSRF-Token")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    logger.info("Application starting")
    yield
    # Close pooled database connections on shutdown.
    await engine.dispose()
    logger.info("Application stopped")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build a configured FastAPI application instance."""
    settings = settings or get_settings()
    configure_logging(level=settings.log_level, json_logs=settings.log_json_resolved)

    docs_enabled = settings.docs_enabled_resolved
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        lifespan=lifespan,
        debug=settings.debug,
        # Total request body limit (includes uploads and multipart overhead).
        max_body_size=settings.max_body_size_bytes,
        # Docs/OpenAPI are disabled in production by default (attack-surface
        # reduction); enable explicitly with DOCS_ENABLED=true if required.
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    # CORS: explicit origin allowlist only; never ["*"] with credentials.
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=list(_CORS_METHODS),
            allow_headers=list(_CORS_HEADERS),
            max_age=600,
        )

    # Middleware (each add_middleware call wraps everything added before it).
    # Execution order, outermost first:
    #   RequestContext -> ErrorHandling -> SecurityHeaders -> CORS
    #     -> DefaultRateLimit -> routes.
    # RequestContext is outermost so the request ID exists before anything
    # logs, and the header is stamped on every response (including errors).
    # The rate limiter is innermost so its 429 envelope still passes through
    # the security-headers and error-handling layers on the way out.
    limiter.enabled = settings.rate_limit_enabled
    app.add_middleware(DefaultRateLimitMiddleware, limit_string=settings.rate_limit_default)
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.is_prod)
    app.add_middleware(ErrorHandlingMiddleware)
    app.add_middleware(RequestContextMiddleware)

    register_exception_handlers(app)
    # slowapi requires the limiter instance on app state.
    app.state.limiter = limiter

    # Stable, unversioned operational endpoints.
    app.include_router(health_router)
    # Versioned API surface.
    app.include_router(api_router, prefix=settings.api_v1_prefix)

    return app


app = create_app()
