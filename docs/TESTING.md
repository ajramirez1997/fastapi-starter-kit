# Testing Guide

Stack: pytest + pytest-asyncio (auto mode) + httpx (`ASGITransport`) +
coverage. 81+ tests: auth flows, authorization, data isolation, CSRF, rate
limiting, lockout, validation, transactions, error envelopes, security
regressions.

## Commands

```bash
uv run pytest                                  # full suite (in-memory SQLite)
uv run pytest --cov=app --cov-report=term      # with coverage (see note below)
uv run pytest tests/test_auth_login_logout.py  # one file
uv run pytest -k "csrf"                        # by keyword
```

Quality gates (run after every change):

```bash
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy app
uv run pip-audit
```

## Against MySQL

The suite defaults to in-memory SQLite (hermetic, fast). To run against real
MySQL — recommended in CI and before releases:

```bash
docker run -d --name fastapi-mysql \
  -e MYSQL_ROOT_PASSWORD=root-local-only -e MYSQL_DATABASE=fastapi_test \
  -e MYSQL_USER=fastapi_user -e MYSQL_PASSWORD=local-dev-only -p 3307:3306 mysql:8.4

TEST_DATABASE_URL=mysql+asyncmy://fastapi_user:local-dev-only@127.0.0.1:3307/fastapi_test \
  uv run pytest
```

Schema is created/dropped per test run inside `TEST_DATABASE_URL`; the
application database is never touched.

## Structure

```
tests/
├── conftest.py               # env defaults, app/client/db fixtures, email capture
├── helpers.py                # CapturingEmailSender, register/login helpers
├── test_health.py            # liveness/readiness incl. DB-down 503
├── test_config.py            # settings validation, prod hardening defaults
├── test_error_handling.py    # error envelope, sanitization, 500 leak-proofing
├── test_security_headers.py  # headers, HSTS, prod docs gating, body limit
├── test_cors.py              # allowlist behavior
├── test_request_context.py   # request-ID generation/echo/log-injection defense
├── test_auth_*.py            # registration, login/logout, verification
├── test_password_*.py        # reset + change flows
├── test_csrf.py              # double-submit binding incl. cookie tossing
├── test_rate_limiting.py     # scoped limits + envelope
├── test_lockout.py           # silent lockout, counter reset
├── test_authorization.py     # RBAC, ownership (BOLA), pagination caps
├── test_user_isolation.py    # cross-user isolation, stolen-cookie death
├── test_database.py          # transaction scoping, bookkeeping durability, cascades
└── test_owasp_security.py    # mass assignment, default limits, cache headers
```

Fixtures: `app` (fresh app, DB override), `client` (httpx with cookie jar),
`email_sender` (captures one-time tokens), `session_factory`
(direct-DB assertions), autouse limiter reset.

## Coverage

```bash
uv run pytest --cov=app --cov-report=term-missing
```

Current: **~95%** of `app/`. Two things worth knowing:

1. `pyproject.toml` sets `coverage.concurrency = ["greenlet", "thread"]`.
   SQLAlchemy's async engine executes driver calls inside greenlets; without
   that setting coverage loses line events after the first greenlet switch and
   falsely reports executed async code (services, dependencies) as missed.
2. The known-measured gaps are defensive branches that require fault
   injection (DB driver failures, IntegrityError races, storage-backend
   errors) and the production email branch — all documented, none security-
   critical.

## Conventions

- New endpoint ⇒ tests: happy path, validation failure, authz failure, and
  any security-relevant regression (see `AGENTS.md` checklist).
- Tests never disable security checks; rate-limit state resets via the
  autouse fixture instead.
- One-time tokens are read from the captured email sender, never guessed.
