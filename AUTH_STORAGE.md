# WHITE HACKER authentication storage

Owner authentication supports two persistence adapters behind one contract (`lib/admin-auth-store.ts`):

1. **Neon Postgres (preferred; required for serverless and multi-instance hosting).** Selected automatically when no `FX1_AUTH_DATABASE_PATH` is configured and a Postgres URL is present (`POSTGRES_URL`, `DATABASE_URL`, `DATABASE_URL_UNPOOLED` or `POSTGRES_URL_NON_POOLING`, in that order). Tables are created idempotently on first use (`lib/schema.ts`): `fx1_owner_sessions`, `fx1_owner_login_throttle`, `fx1_remembered_devices`, `fx1_owner_auth_events`, `fx1_shadowcore_revocations`.
2. **SQLite on durable local storage (single-host installations and the unit tests).** Selected whenever `FX1_AUTH_DATABASE_PATH` is set to an absolute path.

Both adapters store only a SHA-256 hash of each random session ID and of each remembered-device token. Session cookies are HMAC-signed, HTTP-only, `SameSite=Strict`, last a year with that window rolling forward on activity, and are revoked on logout. The login throttle is atomic and applies to the single administrator account, so changing `X-Forwarded-For` cannot reset the counter.

## Required configuration

- `FX1_ADMIN_EMAIL` — required, with no built-in default; an unset or invalid value fails closed.
- `FX1_ADMIN_PASSWORD_HASH` (preferred scrypt verifier) or the legacy `FX1_ADMIN_PASSWORD` (at least 16 bytes; development/test migration path only — always ignored when `NODE_ENV=production` and ignored once a valid hash is set)
- `FX1_SESSION_SECRET` (at least 32 bytes, generated out of band)
- Neon Postgres connection (production) **or** `FX1_AUTH_DATABASE_PATH` (single host, absolute path on durable local storage)

Missing or too-short values fail closed: `isAdminAuthConfigured()` is false and sign-in answers `503`.

## Browser mutation origin validation

All administrator and same-origin API mutations validate the `Origin` header against the trusted allowlist in `lib/request-origin.ts`:

- **Production**: trusted origins are the canonical `FX1_APP_ORIGIN` (or the Vercel platform `VERCEL_PROJECT_PRODUCTION_URL` when unset), optional comma-separated `FX1_APPROVED_ORIGINS`, and the platform-provided `VERCEL_BRANCH_URL` / `VERCEL_URL` deployment hostnames. Only HTTPS origins are accepted; wildcards, `Origin: null`, malformed values, plain HTTP and client-supplied `Host` / `X-Forwarded-*` headers are never trusted.
- **State-changing methods** (`POST`, `PUT`, `PATCH`, `DELETE`) always require a valid `Origin` header. The `Sec-Fetch-Site: same-origin` fallback remains limited to safe `GET` / `HEAD` requests.
- **Local development and tests** additionally accept an `Origin` that exactly matches the request URL origin.

The request URL is never used as a trust source in production because Next.js reconstructs it from proxy headers and the server/router hostname, which can differ from the browser-visible canonical origin.

## Remembered devices and renewal

- Sign-in can opt in to "Remember this device for 30 days". A random token (`fx1_owner_device` cookie, HTTP-only, `SameSite=Strict`) is stored as a SHA-256 hash with its label, user agent and expiry.
- Owner sessions do not expire after 12 hours. Each session is issued for a year; whenever fewer than 30 days remain, any visit to `/api/admin/session` (including the workstation keep-alive while the dashboard is open) or a call to `/api/admin/session/renew` extends the same session record and re-issues the signed cookie for another year. Only sign-out, revocation or the owner not visiting for the full remaining window ends a session.
- If the session cookie is missing, `/api/admin/session/renew` accepts a valid 30-day device token, rotates it (single use — the previous token stops working), creates a fresh session and writes `session_renewed` to the audit table.
- Rotation and token-based revocation use atomic compare-and-swap updates keyed by the presented token hash, so concurrent replay of the same token can succeed at most once and a stale pre-rotation token cannot revoke the rotated device.
- Signing out revokes the session **and** the remembered device on that browser, so a signed-out browser cannot renew itself.
- Administration lists active sessions and remembered devices and can revoke any of them. The current session must be ended with Sign out.
- Owner records are not deleted for inactivity. Expired session rows older than seven days are pruned when a new session is created.

## Owner-session assertions and revocation propagation

Privileged BRAIN and learning routes require a verified owner session, resolve the configured account/device mapping, verify the service identity and required scope with SHADOWCORE HEART, and attach a short-lived Ed25519 `FX1-OWNER-SESSION-V1` assertion bound to the service request nonce. Session, remembered-device and device revocations are queued durably in `fx1_shadowcore_revocations` and delivered to the SHADOWCORE revocation contract endpoint with retries. See `docs/OWNER_SESSION_HEART_CONTRACT.md` for the format and the required SHADOWCORE-side HEART enforcement (not yet present on the current SHADOWCORE branch).

## Not implemented yet

- MFA (TOTP enrolment, recovery codes)
- Self-service recovery (rotate `FX1_ADMIN_PASSWORD_HASH` / `FX1_SESSION_SECRET` in the host secret store instead)
- SHADOWCORE-side owner assertion enforcement and revocation endpoint (documented contract; requires a separate SHADOWCORE change)

## Creating a scrypt verifier

```powershell
$verifierPath = Join-Path $env:TEMP 'fx1-admin-verifier.env'
pnpm auth:hash-password -- --out $verifierPath
```

The helper does not echo the entered password or verifier and refuses to overwrite an existing file. Treat the generated file as a secret and transfer it directly to the deployment secret manager. Never prefix secrets with `NEXT_PUBLIC_`.
