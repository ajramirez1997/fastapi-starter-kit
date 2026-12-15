# AGENTS.md — Working Rules for AI Agents

Production-ready FastAPI starter kit. Python 3.12+, FastAPI, Pydantic v2,
SQLAlchemy 2.0 (async), MySQL, Alembic, Pytest, Argon2id, Ruff, Mypy.

## Guidance precedence

1. Official FastAPI docs + the official `fastapi` skill (`.agents/skills/fastapi/`)
2. Current package docs (SQLAlchemy 2.0, Pydantic v2, pwdlib, PyJWT, Alembic)
3. Community skills in `.opencode/skills/` — see `docs/SKILL_RECONCILIATION.md`
   for known errata; do not follow community guidance that contradicts 1–2
4. This file

## Skill errata (do not follow)

- `python-jose` / `passlib[bcrypt]` → use **PyJWT** + **`pwdlib[argon2]`**
- `model_config = model_config(...)` → use `model_config = ConfigDict(...)`
- `dependency-injector` container → use FastAPI native DI
- `CORS_ORIGINS=["*"]` with credentials → explicit origin allowlist only
- `Base.metadata.create_all` at startup → Alembic only (create_all in tests only)

## Architecture

```
app/
├── api/v1/endpoints/   # HTTP only: parse, delegate, respond. No business logic.
├── api/v1/router.py    # v1 aggregator; router-level prefix/tags/dependencies
├── core/               # config.py, security.py, logging.py, exceptions.py
├── db/                 # base.py (DeclarativeBase), session.py (engine, get_db)
├── middleware/         # security headers, request ID, rate limiting
├── models/             # SQLAlchemy 2.0 models (Mapped[...] / mapped_column)
├── schemas/            # Pydantic v2 request/response DTOs (one per concern)
├── services/           # business logic; owns transactions at call sites
├── repositories/       # persistence; scoped queries; never commit
├── dependencies/       # reusable auth/authz dependencies
└── main.py             # app factory + lifespan
```

- Requests flow: endpoint → service → repository → session. Never skip layers.
- DI: `Annotated[T, Depends(...)]` type aliases; router-level shared dependencies.
- One transaction per request: `get_db` commits on success, rolls back on error;
  repositories/services only `flush()`.
- Sole exception: security bookkeeping that must survive a failed request
  (login-failure counters, lockout) commits explicitly inside the service
  before the error is raised.
- No ABC interfaces or DI containers unless a real second implementation exists.
- Prefer return-type/response-model filtering over manual dict shaping.
- Do NOT use `from __future__ import annotations` in modules defining FastAPI
  endpoints or dependencies: deferred annotations break FastAPI's type
  resolution for non-module-level classes (a locally defined Pydantic model is
  silently treated as a query parameter). Python 3.12 syntax makes the import
  unnecessary; keep all endpoint-visible classes at module level.

## Security invariants (never violate)

- Never hardcode credentials; all secrets from environment via pydantic-settings.
- Never trust client-supplied user IDs; ownership comes from the authenticated
  session; object access always filtered by owner (prevents IDOR/BOLA).
- Passwords: Argon2id via `pwdlib`. Never log passwords, tokens, or hashes.
- Browser auth: opaque session token in `HttpOnly; Secure; SameSite=Lax` cookie
  (insecure flag only when explicitly running HTTP in local dev).
- CSRF protection on all state-changing routes when cookie auth is active.
- Registration/login/reset responses never reveal whether an account exists.
- Reset/verification tokens: random (≥32 bytes), stored hashed, single-use, expiring.
- Explicit Pydantic schemas for every request body (no `dict` passthrough);
  responses via response schemas (no sensitive fields).
- CORS: explicit origins from settings; never `["*"]` with credentials.
- `DEBUG=false` in production; docs UI disabled or protected in production.
- Rate limit auth and sensitive flows; enforce request body limits
  (`max_body_size`); paginate all list endpoints with hard `limit` caps.
- Parameterized queries only (SQLAlchemy expressions; no f-string SQL).
- All outbound HTTP: httpx with timeouts; never fetch raw user-supplied URLs
  without scheme/host validation (SSRF guard).
- Never disable security checks to make tests pass.

## Error handling & logging

- Central handlers: domain exceptions → safe HTTP responses; unknown errors →
  generic 500 (details to logs only, never to clients).
- Structured logging with request IDs; security events (login success/failure,
  password change/reset, permission denials) logged without sensitive values.

## Testing

- Pytest + pytest-asyncio + httpx (`ASGITransport`), dependency overrides,
  per-test schema via `create_all`/`drop_all` on a test database.
- Test DB: `sqlite+aiosqlite` by default; real MySQL via `TEST_DATABASE_URL`
  when set. MySQL-specific behavior gets dedicated tests.
- Security regression tests are mandatory for: object-level authz (IDOR),
  roles/permissions, data isolation, CSRF, rate limiting, reset/verification
  token single-use + expiry, and response-schema leaks.
- Run `pytest`, `ruff check`, `ruff format --check`, and `mypy` after every
  implementation phase. Do not claim tests pass without running them.

## Commands (uv-based; install uv first if missing)

```bash
uv sync                      # install dependencies
uv run fastapi dev           # dev server
uv run pytest                # tests
uv run ruff check . && uv run ruff format --check .   # lint + format
uv run mypy app              # type check
uv run pip-audit             # dependency vulnerabilities
uv run alembic upgrade head  # apply migrations
uv run alembic revision --autogenerate -m "msg"       # create migration
```

## Migrations & data safety

- Alembic is the only schema manager. Never `create_all`/`drop_all` against a
  non-test database. Never write migrations that drop production data without
  explicit human approval.
- Review autogenerated migrations before applying.

## Dependencies

- Add only what a concrete problem requires; prefer stdlib and the official
  skill's tooling (uv, Ruff, HTTPX). Pin runtime deps; update deliberately.
