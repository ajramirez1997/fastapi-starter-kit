"""Aggregator for the v1 API.

All v1 endpoint routers are included here; the app mounts this router under
the configured version prefix (`/api/v1`).
"""

from fastapi import APIRouter

from app.api.v1.endpoints import auth, sessions, users

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(sessions.router)
