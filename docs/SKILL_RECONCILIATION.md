# Skill Reconciliation

How the five installed skills relate, where they conflict, and what this
project adopts. Precedence order (highest first):

1. Official FastAPI documentation + official `fastapi` skill
2. Current package documentation (SQLAlchemy 2.0, Pydantic v2, pwdlib, PyJWT, Alembic)
3. Verified community skills (`fastapi-reviewer`, `fastapi-templates`, `fastapi-expert`, `fastapi-clean-architecture`)
4. Project-specific `AGENTS.md`

## Responsibilities

| Skill | Role in this project |
| --- | --- |
| `fastapi` (official) | Primary framework reference: `Annotated` DI, return types/response models, router-level config, `max_body_size`, async-vs-sync rules, SSE/streaming, tooling (uv, Ruff). |
| `fastapi-reviewer` | Review checklist after implementation phases: auth bypass, SQL interpolation, sensitive data in responses, blocking calls in async routes, CORS misconfiguration, pagination, timeouts. |
| `fastapi-templates` | Project layout, modern auth stack (`pwdlib[argon2]`, PyJWT), testing patterns (`ASGITransport`, dependency overrides), CORS guidance. |
| `fastapi-expert` | Pydantic v2 syntax reference, endpoint/dependency patterns, RBAC dependency pattern. Used with corrections (see errata). |
| `fastapi-clean-architecture` | Layering discipline: routes thin, services hold business logic, repositories own persistence. Adopted selectively (no DI container, no forced ABCs). |

## Overlaps (harmless, mutually reinforcing)

- `Annotated[T, Depends(...)]` type-alias DI — all five agree; official skill mandates it.
- Router-level `prefix`/`tags`/shared dependencies — official + expert.
- `httpx.AsyncClient` + `ASGITransport` for async tests — templates + expert.
- Repositories never commit; one transaction per request — templates + clean-architecture (different wording, same semantics).

## Conflicts and errata (community guidance NOT followed)

| Conflict | Community says | This project does | Why |
| --- | --- | --- | --- |
| JWT library | `fastapi-expert`: `python-jose` | **PyJWT** | python-jose is unmaintained with historical CVEs; official FastAPI docs now use PyJWT. |
| Password hashing | `fastapi-expert`: `passlib[bcrypt]` (bcrypt) | **`pwdlib[argon2]` (Argon2id)** | passlib is unmaintained (bcrypt 4.x breakage); project requires Argon2id; official docs use pwdlib. |
| Pydantic config syntax | `fastapi-expert` example: `model_config = model_config(...)` | **`model_config = ConfigDict(...)`** | `model_config()` is not a Pydantic API; ConfigDict is correct. |
| DI container | `fastapi-clean-architecture`: `dependency-injector` container, `@inject` decorators | **FastAPI native DI only** | Avoids an extra dependency and a second DI system; official skill shows native DI is sufficient. |
| Engine default CORS | `fastapi-clean-architecture`: `CORS_ORIGINS=["*"]` with `allow_credentials=True` | **Explicit origin allowlist; never `*` with credentials** | The `*`+credentials combination makes Starlette echo any origin; flagged High by `fastapi-reviewer`. |
| Schema management | `fastapi-expert`: `Base.metadata.create_all` in lifespan | **Alembic only** (create_all in tests only) | create_all at startup drifts from migrations and is unsafe in production. |
| Layer ceremony | `fastapi-clean-architecture`: ABC interfaces per service/repository, dataclass entities, DTO mappers, `I*` prefixes | **Concrete repositories/services, SQLAlchemy models + Pydantic schemas** | Starter kit avoids unnecessary abstraction; boundaries kept, ceremony dropped. |
| Engine `echo=True` | several examples hardcode it | **Settings-driven, off in production** | Leaks SQL (and data) to logs. |

## Outdated conventions corrected

- `sqlalchemy.orm.sessionmaker` → `sqlalchemy.ext.asyncio.async_sessionmaker` (templates example).
- `Optional[X]` → `X | None` (per official skill; expert agrees).
- `ORJSONResponse`/`UJSONResponse` → not used (deprecated per official skill).

## Missing security requirements (added by this project, sourced from OWASP)

None of the five skills fully cover: CSRF protection for cookie sessions,
rate limiting and bypass resistance, login throttling, secure session
revocation/logout, email verification and password-reset token handling
(one-time, hashed at rest, no user enumeration), security headers, SSRF
guards, mass-assignment defense via explicit schemas, request body limits,
and security regression tests. These are first-class requirements here
(see `AGENTS.md` and the OWASP mapping presented at approval).

## Missing testing requirements (added by this project)

Security regression tests: IDOR/object-level authz, role enforcement,
data isolation, CSRF enforcement, rate limiting, password-reset token
single-use/expiry, and response-schema leak tests. Plus the skills'
baseline: auth flows, validation, transactions, error handling.
