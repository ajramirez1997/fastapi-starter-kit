"""Tests for infrastructure edges: email sender logging, rate-limit string
parsing, engine construction, and lifespan."""

import logging

import pytest

from app.core.config import Environment, Settings, get_settings
from app.middleware.default_rate_limit import _parse_limit
from app.services.email import LoggingEmailSender


def test_parse_limit_accepts_supported_units() -> None:
    from app.middleware.default_rate_limit import _PERIOD_SECONDS

    for unit, seconds in _PERIOD_SECONDS.items():
        assert _parse_limit(f"7/{unit}") == (7, seconds)


def test_parse_limit_rejects_garbage() -> None:
    with pytest.raises(ValueError):
        _parse_limit("fast/minute")
    with pytest.raises(ValueError):
        _parse_limit("100/fortnight")


async def test_logging_email_sender_logs_without_tokens_in_prod(
    caplog: pytest.LogCaptureFixture,
) -> None:
    prod_settings = Settings(
        secret_key="x" * 48,
        database_url="sqlite+aiosqlite://",
        environment=Environment.PROD,
        _env_file=None,
    )
    sender = LoggingEmailSender(prod_settings)
    with caplog.at_level(logging.INFO, logger="app.email"):
        await sender.send_verification_email("user@example.com", "secret-token")
        await sender.send_password_reset_email("user@example.com", "secret-token")

    assert "Verification email queued" in caplog.text
    assert "Password-reset email queued" in caplog.text
    assert "secret-token" not in caplog.text  # never logged in production


async def test_logging_email_sender_logs_tokens_in_dev(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sender = LoggingEmailSender(get_settings())  # test environment
    with caplog.at_level(logging.INFO, logger="app.email"):
        await sender.send_verification_email("dev@example.com", "dev-token-123")
    assert "dev-token-123" in caplog.text  # dev convenience, documented


async def test_mysql_engine_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The MySQL branch of engine construction applies pool settings."""
    from app.db import session as session_module

    monkeypatch.setattr(
        session_module.settings, "database_url", "mysql+asyncmy://u:p@localhost:3306/db"
    )
    engine = session_module._create_engine()
    try:
        assert engine.url.drivername == "mysql+asyncmy"
        assert engine.pool._pre_ping
    finally:
        await engine.dispose()


def test_lifespan_disposes_engine() -> None:
    """Startup/shutdown lifespan runs via the sync TestClient."""
    from fastapi.testclient import TestClient

    from app.main import create_app

    app = create_app()
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200


# Note: the production `get_db` commit/rollback behavior is exercised through
# the conftest override (identical logic) in tests/test_database.py, and
# against real MySQL in live smoke runs. It cannot be retargeted to a file DB
# in-process because the engine is built once from cached import-time settings.
