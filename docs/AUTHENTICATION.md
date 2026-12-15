# Authentication & Authorization

Cookie-session authentication with Argon2id password hashing, CSRF
protection, and role-based authorization. Design rationale:
`docs/SKILL_RECONCILIATION.md` (cookie sessions vs JWT), security mapping:
`SECURITY.md`.

## Model

Opaque 384-bit session tokens in an `HttpOnly; Secure; SameSite=Lax` cookie;
the server stores only the token's SHA-256 hash. Consequences:

- Logout and "revoke all sessions" are instant (row deletion).
- A database leak exposes no usable credentials.
- JWT was rejected for browser auth: revocation requires a denylist (stateful
  anyway) and tokens readable by JavaScript are XSS-stealable.

Two cookies are issued at login:

| Cookie | HttpOnly | Purpose |
| --- | --- | --- |
| `session` | yes | Opaque session token; sent automatically by the browser |
| `csrftoken` | no | CSRF token; the frontend must echo it in `X-CSRF-Token` on every state-changing request |

`Secure` is set in production only (plain-HTTP dev would break it).

## Endpoints (`/api/v1/auth`)

| Method | Path | Auth | CSRF | Rate limit | Body |
| --- | --- | --- | --- | --- | --- |
| POST | `/register` | — | — | 3/min per IP | email, password (15-128), display_name? |
| POST | `/login` | — | — | 5/min per IP | email, password |
| POST | `/logout` | session | ✅ | default | — |
| POST | `/verify-email` | — | — | 5/min | token |
| POST | `/resend-verification` | — | — | 3/min | email |
| POST | `/forgot-password` | — | — | 3/min | email |
| POST | `/reset-password` | — | — | 5/min | token, new_password |
| POST | `/change-password` | session | ✅ | default | current_password, new_password |

User endpoints: `GET /api/v1/users/me` (session), `GET /api/v1/users` (admin),
`GET|DELETE /api/v1/users/me/sessions[/{id}]` (session + CSRF, ownership-scoped).

## Flow details

- **Registration** creates an unverified user and emails a 24 h single-use
  verification token (stored hashed). Login is refused (403
  `email_not_verified`) until verification. Duplicate email → 409.
- **Login** verifies the password (Argon2id); unknown emails burn the same
  hash cost as real ones. Failures always return
  `401 "Invalid email or password"`. After 5 consecutive failures the account
  is silently locked for 15 minutes (locked logins fail identically; the
  event is logged server-side). Success resets the counter, rotates the
  session (fixation-safe), records IP + sanitized user-agent.
- **Logout** deletes the session row and clears both cookies.
- **Password reset** emails a 30 min single-use token; consuming it sets the
  new password and **revokes all sessions**. Re-requesting invalidates prior
  tokens. Unknown emails get the same response as known ones.
- **Password change** requires the current password, revokes all *other*
  sessions, and keeps the current session alive.

## CSRF mechanics

The `X-CSRF-Token` header must equal the `csrftoken` cookie (attacker sites
can neither read nor set our cookie) and its hash must match the session row
(defeats cookie tossing). Comparisons are constant-time.

## Email delivery

`LoggingEmailSender` is the starter implementation: it logs the action and in
non-production environments includes the raw token for manual testing
(production logs never contain tokens). Swap an SMTP/API provider in behind
the `EmailSender` protocol (`app/services/email.py`).

## Configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| `SESSION_TTL_MINUTES` | 10080 (7 days) | Session and cookie lifetime |
| `VERIFICATION_TOKEN_TTL_MINUTES` | 1440 | Email verification token TTL |
| `RESET_TOKEN_TTL_MINUTES` | 30 | Password reset token TTL |
| `MAX_FAILED_LOGINS` / `LOCKOUT_MINUTES` | 5 / 15 | Lockout policy |
| `PASSWORD_MIN_LENGTH` / `_MAX_LENGTH` | 10 / 128 | Password policy (NIST length-first) |
| `SESSION_COOKIE_NAME` / `CSRF_COOKIE_NAME` | session / csrftoken | Consider `__Host-` prefixes in production |
