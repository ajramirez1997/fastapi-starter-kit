# Security Documentation

Security model of this starter kit, mapped to the OWASP API Security Top 10
(2023) and the OWASP Cheat Sheet Series. Audited with the
`api-security-auditor` methodology (reconnaissance → static review → manual
analysis → regression tests). Standards version: OWASP API Top 10 **2023**.

## Authentication model

- **Opaque server-side sessions** (chosen over JWT after comparing both;
  see `docs/SKILL_RECONCILIATION.md`): a 384-bit random token in an
  `HttpOnly; Secure; SameSite=Lax` cookie; the server stores only its SHA-256
  hash. Revocation = row deletion, so logout and password reset are instant.
- Passwords hashed with **Argon2id** (`pwdlib`); unknown-email logins burn the
  same hash cost as real ones (no timing/existence oracle).
- **CSRF**: double-submit token, readable by JS, echoed in `X-CSRF-Token` and
  bound to the session row (defeats cookie tossing). Required on every
  state-changing authenticated route.
- Password reset / email verification tokens: 384-bit random, single-use,
  expiring (30 min / 24 h), stored hashed; reset revokes every session.
- Login throttling: per-IP rate limit + silent progressive account lockout
  (5 consecutive failures → 15 min), identical error text for all failures.

## OWASP API Security Top 10 (2023) coverage

| # | Category | Controls | Regression tests |
| --- | --- | --- | --- |
| API1 | Broken Object Level Authorization | Session identity only; ownership filtered in repository queries; not-owned objects return 404 (indistinguishable from missing) | `test_authorization.py` (cross-user session revoke → 404, victim unaffected) |
| API2 | Broken Authentication | Argon2id, generic errors, silent lockout, session fixation prevention, secure cookie flags, hashed token storage, session revocation on reset/change | `test_auth_*.py`, `test_lockout.py`, `test_password_*.py` |
| API3 | Broken Object Property Level Authorization | Explicit Pydantic DTOs per concern (no `dict` passthrough, no `**model_dump` into ORM); response schemas exclude credentials/hashes; mass assignment ignored | `test_owasp_security.py` (7-field mass-assignment probe), leak assertions across suites |
| API4 | Unrestricted Resource Consumption | App-wide default per-IP limit (100/min), tighter auth (5/min) and email (3/min) scopes, `max_body_size` (1 MiB → 413), pagination hard cap (100 → 422), DB pool bounds, readiness probe timeout | `test_rate_limiting.py`, `test_owasp_security.py`, `test_security_headers.py` |
| API5 | Broken Function Level Authorization | Role enum + `require_roles`/`AdminUser` dependencies; admin list admin-only; server-side checks only | `test_authorization.py` (user → 403, admin → 200) |
| API6 | Unrestricted Access to Sensitive Business Flows | Registration/resend/reset throttled per IP; lockout blunts credential stuffing; verification required before login | `test_rate_limiting.py` |
| API7 | SSRF | No endpoint fetches user-supplied URLs; outbound HTTP must use httpx **with timeouts** (project rule, `AGENTS.md`). Revisit before adding any URL-fetching feature | n/a (no attack surface) |
| API8 | Security Misconfiguration | Fail-fast typed settings; `DEBUG` forbidden in prod; docs/OpenAPI off in prod; CORS explicit allowlist (`*` rejected at config); security headers incl. `Cache-Control: no-store`; HSTS in prod; secrets only via env; wildcard-CORS validator | `test_config.py`, `test_security_headers.py`, `test_cors.py` |
| API9 | Improper Inventory Management | Single versioned surface `/api/v1`; stable operational paths (`/health*`); OpenAPI metadata; error envelope with request IDs | `test_health.py`, `test_error_handling.py` |
| API10 | Unsafe Consumption of APIs | No external API calls in the starter; rule: httpx with explicit timeouts + TLS verification + response validation before use | n/a (no attack surface) |

Additional hardening: parameterized ORM queries only; request-ID sanitization
(log-injection safe); user-agent control-character stripping; DB-level CHECK
constraints for enum columns; deterministic constraint naming; `pip-audit` in
the quality gates; login-failure bookkeeping commits even when the request
fails (locks are not rolled back).

## Accepted risks & production notes

- **Login CSRF** (attacker logs the victim into the attacker's account) is not
  mitigated — the pre-login double-submit would need an anonymous CSRF cookie.
  Add it if your threat model requires it.
- **In-memory rate limiting is per-process.** Behind multiple workers/instances
  the effective limit multiplies. Move to a shared backend (Redis via
  `limits`) before horizontal scaling.
- **Cookie prefix**: consider `__Host-` cookie names in production
  (`SESSION_COOKIE_NAME=__Host-session`) for additional cookie-tossing
  defense; requires HTTPS and path `/`.
- **Email delivery** is a logging stub; wire a real provider behind
  `EmailSender` and never log tokens in production (the stub only does in dev).
- **Expired-session cleanup** runs opportunistically at login; schedule a
  periodic job (e.g. `DELETE FROM user_sessions WHERE expires_at < NOW()`) for
  large deployments.
- Set a strict `Content-Security-Policy` on the frontend origin; it is not
  this API's responsibility.
- Run behind TLS-terminating proxy; set `TRUSTED_PROXIES` to the proxy count
  so client-IP rate limiting cannot be spoofed.

## Verification status

Verified by the automated suite (81 tests) and live smoke runs; this does not
establish that the application is free of security vulnerabilities. A manual
penetration test is recommended before production use.
