"""Health check endpoints.

Stable, unversioned paths for load balancers and orchestrators:
- `/health`       liveness: the process is up (no dependencies touched).
- `/health/ready` readiness: dependencies (database) are reachable.

`/health/ready` uses the same session dependency as the rest of the API so
tests can override it consistently.
"""

import asyncio

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.exceptions import ServiceUnavailableError
from app.core.logging import get_logger
from app.db.session import DBSession

logger = get_logger(__name__)
router = APIRouter(tags=["health"])

_READINESS_TIMEOUT_SECONDS = 2.0


class HealthStatus(BaseModel):
    status: str
    version: str | None = None


@router.get("/health", response_model=HealthStatus)
async def liveness() -> HealthStatus:
    settings = get_settings()
    return HealthStatus(status="ok", version=settings.app_version)


@router.get("/health/ready", response_model=HealthStatus)
async def readiness(db: DBSession) -> HealthStatus:
    try:
        await asyncio.wait_for(db.execute(text("SELECT 1")), _READINESS_TIMEOUT_SECONDS)
    except (TimeoutError, SQLAlchemyError, OSError) as exc:
        logger.warning("Readiness check failed: %s", exc)
        raise ServiceUnavailableError("Dependencies unavailable") from exc
    return HealthStatus(status="ok")
