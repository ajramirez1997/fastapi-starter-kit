# API Reference

Interactive OpenAPI docs at `/docs` (dev/test only; disabled in production by
default — `DOCS_ENABLED=true` to force). This page is the curated reference.

## Conventions

- Base path: `/api/v1`. Health endpoints are unversioned: `/health`,
  `/health/ready`.
- Success responses are resource-shaped JSON (Pydantic response models filter
  every field).
- **Error envelope** (all non-2xx responses):

```json
{
  "error": {
    "code": "not_found",
    "message": "Resource not found",
    "details": null
  },
  "request_id": "c52a49a459c24a14ad7fff7ab3a9f290"
}
```

- Every response carries `X-Request-ID` (echo your own for correlation;
  untrusted values are replaced). Errors also include it in the body.
- Error codes: `http_error`, `validation_error` (422, details list loc/msg/type
  only), `unauthenticated` (401), `email_not_verified` (403), `permission_denied`
  (403, incl. CSRF failures), `not_found` (404), `conflict` (409),
  `invalid_token` (400), `rate_limited` (429, `Retry-After` header),
  `service_unavailable` (503), `internal_error` (500, generic — details only in
  logs).

## Endpoints

### Health (unversioned, unthrottled)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/health` | Liveness: process up; returns `{status, version}` |
| GET | `/health/ready` | Readiness: database `SELECT 1` within 2 s; 503 envelope when down |

### Auth — see `AUTHENTICATION.md` for full flow semantics

| Method | Path | Auth | Body → Response |
| --- | --- | --- | --- |
| POST | `/api/v1/auth/register` | — | UserCreate → `200` MessageResponse |
| POST | `/api/v1/auth/login` | — | LoginRequest → `200` UserPublic + cookies |
| POST | `/api/v1/auth/logout` | session+CSRF | — → `200` MessageResponse |
| POST | `/api/v1/auth/verify-email` | — | token → `200` MessageResponse |
| POST | `/api/v1/auth/resend-verification` | — | email → `200` MessageResponse |
| POST | `/api/v1/auth/forgot-password` | — | email → `200` MessageResponse |
| POST | `/api/v1/auth/reset-password` | — | token, new_password → `200` MessageResponse |
| POST | `/api/v1/auth/change-password` | session+CSRF | current_password, new_password → `200` MessageResponse |

### Users

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| GET | `/api/v1/users/me` | session | Own profile (UserPublic) |
| GET | `/api/v1/users` | admin | Paginated list; `offset` ≥ 0, `limit` 1-100 |
| GET | `/api/v1/users/me/sessions` | session+CSRF | Own active sessions (id, created_at, expires_at, ip, user_agent, is_current) |
| DELETE | `/api/v1/users/me/sessions/{id}` | session+CSRF | Revoke own session; `204`. Not-owned → `404` |

`UserPublic`: `id, email, display_name, role, is_active, is_verified,
created_at` — never credentials or internal counters.

## Client checklist (browser SPA)

1. After login, read the `csrftoken` cookie.
2. Send `X-CSRF-Token: <value>` on every POST/PUT/PATCH/DELETE.
3. Handle 401 by redirecting to login; handle 429 with the `Retry-After` header.
4. Never store or send the `session` cookie manually — the browser does it.
