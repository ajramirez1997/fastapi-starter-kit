"""Settings validation tests: fail-fast configuration and safe defaults."""

import pytest
from pydantic import ValidationError

from app.core.config import Environment, Settings

_DATABASE_URL = "sqlite+aiosqlite://"
_VALID_SECRET = "x" * 48


def _settings(**overrides: object) -> Settings:
    kwargs: dict[str, object] = {
        "secret_key": _VALID_SECRET,
        "database_url": _DATABASE_URL,
        "_env_file": None,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)  # type: ignore[arg-type]


def test_missing_secret_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(ValidationError, match="secret_key"):
        Settings(database_url=_DATABASE_URL, _env_file=None)  # type: ignore[call-arg]


def test_short_secret_key_is_rejected() -> None:
    with pytest.raises(ValidationError, match="secret_key"):
        _settings(secret_key="too-short")


def test_prod_rejects_debug_mode() -> None:
    with pytest.raises(ValidationError, match="DEBUG"):
        _settings(environment=Environment.PROD, debug=True)


def test_wildcard_cors_origin_is_rejected() -> None:
    with pytest.raises(ValidationError, match="CORS_ORIGINS"):
        _settings(cors_origins=["*"])


def test_prod_defaults_are_secure() -> None:
    settings = _settings(environment=Environment.PROD)
    assert settings.docs_enabled_resolved is False  # docs off in prod
    assert settings.cookie_secure is True
    assert settings.log_json_resolved is True  # structured logs in prod


def test_dev_defaults_are_convenient() -> None:
    settings = _settings(environment=Environment.DEV)
    assert settings.docs_enabled_resolved is True
    assert settings.cookie_secure is False
    assert settings.log_json_resolved is False


def test_explicit_overrides_win_over_defaults() -> None:
    settings = _settings(environment=Environment.PROD, docs_enabled=True)
    assert settings.docs_enabled_resolved is True
