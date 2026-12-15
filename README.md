# FastAPI Starter Kit

Production-ready FastAPI starter: Python 3.12+, FastAPI 0.166+, Pydantic v2,
async SQLAlchemy 2.0, MySQL 8, Alembic, cookie-session authentication with
Argon2id, and OWASP API Security Top 10 (2023) aligned protections.

Built under a documented skill-driven workflow (see `AGENTS.md` and
`docs/SKILL_RECONCILIATION.md`); every phase landed with executed tests.

## Features

- **Foundation** — app factory, typed fail-fast settings (dev/prod), async
  engine lifecycle, transaction-per-request, centralized error envelope with
  request-ID correlation, structured JSON logging, security headers, CORS
  allowlist, body limits, `/health` + `/health/ready`.
- **Auth** — register → email verification → login → logout; forgot/reset
  password; change password; opaque server-side sessions in `HttpOnly`
  cookies; CSRF double-submit tokens bound to the session; silent account
  lockout; single-use hashed tokens; no user enumeration anywhere.
- **Authorization** — role-based (user/admin) dependencies, admin-only
  endpoints, ownership-scoped session management (BOLA-proof by construction).
- **Data layer** — SQLAlchemy 2.0 async models with deterministic constraint
  naming, Alembic migrations (async, credentials from env), MySQL tuned
  (InnoDB/utf8mb4, pool pre-ping + recycling), DB-level enum CHECKs.
- **Security** — OWASP API Top 10 mapped control-by-control in
  [`docs/SECURITY.md`](docs/SECURITY.md) with regression tests (81+).
- **Quality gates** — pytest (95% truthful coverage), ruff, mypy (strict-ish),
  pip-audit, all verified against SQLite *and* real MySQL 8.4.

## Quick start

```bash
# 1. Install uv (https://docs.astral.sh/uv/), then:
uv sync

# 2. Configure the environment
copy .env.example .env        # Windows  (macOS/Linux: cp .env.example .env)
#    set SECRET_KEY:  uv run python -c "import secrets; print(secrets.token_urlsafe(48))"
#    set DATABASE_URL for your MySQL (local Docker one-liner in docs/DATABASE.md)

# 3. Apply migrations
uv run alembic upgrade head

# 4. Run the development server
uv run fastapi dev            # http://127.0.0.1:8000/docs
```

## Configuration

All settings come from the environment (or `.env`); the app refuses to boot
with missing secrets or insecure production combinations. Key variables:

| Variable | Default | Notes |
| --- | --- | --- |
| `ENVIRONMENT` | `dev` | `dev` / `test` / `prod` (drives cookie security, docs, logs) |
| `DEBUG` | `false` | Rejected in prod |
| `SECRET_KEY` | — required | ≥ 32 chars; session/CSRF signing |
| `DATABASE_URL` | — required | `mysql+asyncmy://user:pass@host:3306/db` |
| `CORS_ORIGINS` | `[]` | JSON array of explicit origins; `["*"]` rejected |
| `MAX_BODY_SIZE_BYTES` | 1048576 | Total request body limit (→ 413) |
| `RATE_LIMIT_*` | see `.env.example` | Default / auth / email scopes; `TRUSTED_PROXIES` for proxy topologies |

Full list with comments: [`.env.example`](.env.example).

## Documentation

| Document | Contents |
| --- | --- |
| [`docs/API.md`](docs/API.md) | Endpoint reference, error envelope, client checklist |
| [`docs/AUTHENTICATION.md`](docs/AUTHENTICATION.md) | Auth model, flows, CSRF, configuration |
| [`docs/DATABASE.md`](docs/DATABASE.md) | Provisioning, connections, migration workflow & rules |
| [`docs/TESTING.md`](docs/TESTING.md) | Test commands, MySQL mode, structure, coverage notes |
| [`docs/SECURITY.md`](docs/SECURITY.md) | OWASP Top 10 mapping, accepted risks, hardening notes |
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | Production process, proxy config, checklist |
| [`docs/SKILL_RECONCILIATION.md`](docs/SKILL_RECONCILIATION.md) | How the five installed FastAPI skills were reconciled (with errata) |
| [`AGENTS.md`](AGENTS.md) | Working rules for AI agents (precedence, invariants, gates) |

## Project structure

```
app/
├── api/v1/endpoints/   # HTTP only: parse, delegate, respond
├── api/v1/router.py    # v1 aggregator
├── core/               # config, security, logging, exceptions, rate limit, cookies
├── db/                 # base (metadata, mixin), session (engine, get_db)
├── middleware/         # request ID, security headers, error handling, default rate limit
├── models/             # SQLAlchemy 2.0 models
├── schemas/            # Pydantic v2 DTOs
├── services/           # business logic (auth flows, email)
├── repositories/       # persistence; flush-only; owner-scoped queries
├── dependencies/       # reusable auth/authz/DI providers
└── main.py             # app factory + lifespan
migrations/             # Alembic (async env)
tests/                  # 81+ tests incl. security regressions
```

## Quality gates

```bash
uv run pytest                                  # tests
uv run pytest --cov=app --cov-report=term      # tests + coverage (~95%)
uv run ruff check . && uv run ruff format --check .   # lint + format
uv run mypy app                                # type check
uv run pip-audit                               # dependency vulnerabilities
```

## Skills

Five FastAPI skills are installed for agent-driven development: the official
`fastapi` skill (`.agents/skills/fastapi/`, installed via
`uvx library-skills install --skill fastapi --yes --copy`) plus four reviewed
community skills (`.opencode/skills/`, MIT; sources and errata in
[`.opencode/skills/ATTRIBUTION.md`](.opencode/skills/ATTRIBUTION.md)).
