# WHITE HACKER → SHADOWCORE owner-session / HEART contract

WHITE HACKER is the sole human owner/admin entry point. SHADOWCORE HEART remains the final authorization authority. This contract extends the signed service channel (`FX1-SERVICE-REQUEST-V1`) with a short-lived owner-session assertion and a durable revocation propagation path.

## Trust flow

```
owner browser session (WHITE HACKER cookie, server-verified)
  -> WHITE HACKER maps the session to the configured SHADOWCORE account/device
  -> WHITE HACKER verifies the service identity + required owner scope with HEART (/auth/verify)
  -> WHITE HACKER issues a signed, nonce-bound, short-lived owner assertion
  -> Ed25519 signed service request + X-FX1-Owner-Assertion
  -> SHADOWCORE HEART verifies service auth, assertion signature, nonce binding, owner grant, revocation state and scope
  -> independent authorization -> BRAIN / MIND
```

Browser state, email addresses, session cookies and device identifiers never grant SHADOWCORE authority on their own. A SHADOWCORE owner grant must be created through SHADOWCORE's own independent authorization/approval process; the assertion only proves that a WHITE HACKER owner session requested a scope and binds that request to the mapped account/device.

## WHITE HACKER implementation (this repository)

- `lib/owner-session-assertion.ts` — canonical assertion format, Ed25519 signing, parsing and verification.
- `lib/shadowcore-client.ts` — attaches the assertion to privileged signed requests and performs HEART pre-verification (`verifyShadowcoreHeartAuthorization`). The service request signature continues to cover method, exact original URL, timestamp, nonce and raw body hash.
- `lib/owner-heart-gate.ts` — requires a verified owner session, the configured account/device mapping and a successful HEART verification before privileged calls (`brain/query`, `learning/*`).
- `lib/shadowcore-revocations.ts` — durable revocation outbox and delivery retries.
- `fx1_shadowcore_revocations` (Postgres) / `fx1_shadowcore_revocations_sqlite` — queued revocations with idempotency keys.

### Assertion format

Version: `FX1-OWNER-SESSION-V1`. Transport header: `X-FX1-Owner-Assertion: <payload>.<signature>` where `<payload>` is base64url JSON claims and `<signature>` is base64url Ed25519 over the canonical JSON array (UTF-8):

```
["FX1-OWNER-SESSION-V1","white-hacker",keyId,sessionRef,accountId,deviceId,scopesCsv,requestNonce,issuedAt,expiresAt,jti]
```

Claims:

| Field | Meaning |
| --- | --- |
| `version` | Literal `FX1-OWNER-SESSION-V1`. |
| `serviceId` | Literal `white-hacker`. |
| `keyId` | Must match the active `X-FX1-Key-ID` used to sign the service request. |
| `sessionRef` | First 24 hex characters of the SHA-256 owner-session ID hash (matches WHITE HACKER session reference and audit logs). |
| `accountId` | Mapped SHADOWCORE account (`fx1_<64 lowercase hex>`), matching the request body `accountId`. |
| `deviceId` | Mapped device identifier, matching the request body `deviceId`. |
| `scopes` | One scope per privileged request: `brain:query`, `learning:read`, `learning:write`, `learning:review`, `learning:delete`, `observations:write`, `feedback:write`, `devices:read`, `devices:manage`. |
| `requestNonce` | Must equal the service request `X-FX1-Nonce`. Prevents replay on a different request; the service channel also rejects reused nonces. |
| `issuedAt` / `expiresAt` | Unix seconds. Default lifetime 60 s, maximum 120 s. |
| `jti` | Random 32-character identifier for audit correlation. |

### Verification performed by WHITE HACKER

1. Owner session and optional remembered device are verified server-side.
2. Account/device mapping is resolved from `FX1_ACCOUNT_ID` (or the configured owner email) and `FX1_DEVICE_ID`.
3. `GET /api/integrations/white-hacker/v1/auth/verify` confirms the service identity, key ID and required scope before any privileged call; the assertion is sent on this verification request as well.
4. Privileged requests carry a fresh assertion bound to the fresh service nonce; failures are classified and never silently upgrade to another SHADOWCORE scope.

### Irreversible learning deletion (`learning:delete`)

SHADOWCORE remediation PR #15 (`Fx1cryptos/shadow-core` PR #15) gives irreversible learning-record deletion its own HEART permission. `learning:review` (and every other scope) no longer authorizes `POST /api/integrations/white-hacker/v1/learning/records/:recordId/delete`, and existing grants do not satisfy the new permission.

- WHITE HACKER requests deletion only through `DELETE /api/learning/:recordId`, which requires a fresh owner authorization grant (`learning:record_delete`), then a HEART check of the exact `learning:delete` scope (service key permission **and** HEART owner grant for this session), then a durable intent audit before the signed request leaves WHITE HACKER, then the signed `FX1-SERVICE-REQUEST-V1` delete request carrying an `FX1-OWNER-SESSION-V1` assertion whose single scope is `learning:delete`. A `learning:review` grant is never sent for a delete and never accepted as a substitute.
- The service key receives `learning:delete` only when an FX1 account owner provisions an account-scoped key whose explicit `permissions` array includes it. Existing keys and default (unscoped) keys do not inherit it.
- `learning:delete` can be requested in `Settings & integrations` only as an explicit opt-in: it is absent from the default requested permissions, granting or revoking it requires fresh owner authorization (`shadowcore:delete_permission`), and the grant/revocation is audited (`learning_delete_permission_granted` / `learning_delete_permission_revoked`).
- When HEART denies the scope, the key or owner grant was revoked, or the intent audit cannot be stored, the delete fails closed and SHADOWCORE is never asked to delete the record.

### Revocation propagation

Revocations are written locally first (sign-out, session revocation, revoke-all-other-sessions, remembered device revocation, device revocation) and then queued in the durable outbox. Delivery sends a signed `POST /api/integrations/white-hacker/v1/owner/session/revocations` request per record with:

```json
{
  "version": "FX1-OWNER-SESSION-V1",
  "idempotencyKey": "owner-session:<sessionRef>",
  "subjectType": "owner_session | remembered_device | device",
  "sessionRef": "<24 hex or null>",
  "deviceId": "<device or null>",
  "accountId": "fx1_<64 hex or null>",
  "reason": "owner_session_revoked",
  "revokedAt": "2026-12-24T12:00:00.000Z"
}
```

Transient transport failures stay `pending` and are retried (including when the connection portal runs diagnostics). Missing endpoints, permission failures and configuration errors are recorded as `failed` with a reason. Diagnostics expose revocation counts and the last flush result.

## Required SHADOWCORE changes (separate repository)

The current SHADOWCORE branch `feature/shared-ai-engine-white-hacker` at `5be026f` does not yet accept owner assertions or expose the revocation endpoint. That repository must remain separate and implement:

1. **HEART assertion verification** on privileged signed service requests: accept optional `X-FX1-Owner-Assertion`, verify the canonical Ed25519 signature with the active service public key, require `keyId`/`serviceId` match, `requestNonce === X-FX1-Nonce`, freshness/≤120 s lifetime, `accountId`/`deviceId` match the request credential, and an active, non-revoked SHADOWCORE owner grant covering the requested scope. Reject invalid, expired or revoked assertions with `401`/`403` and audit the decision.
2. **Owner grant storage** created only through SHADOWCORE's independent owner ceremony/approval (no inference from email, browser cookie or WHITE HACKER session alone), with explicit revocation state.
3. **Revocation endpoint** `POST /api/integrations/white-hacker/v1/owner/session/revocations`, requiring a dedicated service permission (for example `owner:session:revoke`), validating the body above and idempotently revoking grants keyed by `sessionRef` / `deviceId` / `idempotencyKey`. It must audit every revocation and fail closed.

Until those changes are deployed, WHITE HACKER enforces HEART service verification and attaches assertions on every privileged call, but SHADOWCORE will not consume the assertion and revocation records remain queued inside WHITE HACKER. The connection portal labels this capability accordingly; no verified owner authority is claimed.
