# WHITE HACKER ↔ SHADOWCORE Command Centre adapter (aligned with SHADOWCORE PR #14)

> **Status: disabled by default.** The adapter is aligned with the SHADOWCORE Command Centre implementation in `Fx1cryptos/shadow-core` PR #14 (commit `4d2c19d4833c3786f6a5c004acfb1bc5bb4f5714`, `server/commandCentre.ts` and `docs/command-centre.md`). It becomes able to send a request only when an operator explicitly sets `SHADOWCORE_COMMAND_CENTRE_ENABLED=true` together with a valid signed service channel and FX1 device credential. Every SHADOWCORE response is validated strictly against the PR #14 shapes below; anything else is reported as `contract_mismatch` and never interpreted as success. Verification is by source alignment and fixtures — **not** a live staging backend.

## SHADOWCORE PR #14 contract

Reference: `Fx1cryptos/shadow-core` PR #14 @ `4d2c19d4833c3786f6a5c004acfb1bc5bb4f5714`.

| Method | Path | Permission | Rate limit |
| --- | --- | --- | --- |
| POST | `/api/integrations/white-hacker/v1/command-centre/status` | HEART `devices:read` owner assertion + service key `service:status:read` | 30/min per key |
| POST | `/api/integrations/white-hacker/v1/command-centre/commands` | HEART `devices:read` owner assertion | 5/min per key |

Both routes require `POST` with `Content-Type: application/json`, a fresh `FX1-SERVICE-REQUEST-V1` signature (`X-FX1-Service-ID`, `X-FX1-Key-ID`, `X-FX1-Timestamp`, `X-FX1-Nonce`, `X-FX1-Signature`), and a fresh nonce-bound `X-FX1-Owner-Assertion: FX1-OWNER-SESSION-V1` carrying the single owner scope `devices:read`. Each request uses a new nonce and assertion, a 3-second deadline and rejects redirects. Contract version label used by WHITE HACKER: `FX1-COMMAND-CENTRE-V1` (a WHITE HACKER descriptor only — SHADOWCORE does not use a version field).

**SHADOWCORE rejects any request field outside its allowlist with `400`.** The PR #14 routes do **not** accept or echo a `version`, `requestId`, `commandId`, `targetDeviceId`, `reason` or `checkedAt`. WHITE HACKER therefore sends only the fields below and generates a local `commandId` for its own audit correlation (it is never transmitted).

### `status` request body (exact fields)

```json
{
  "accountId": "fx1_<64 hex>",
  "deviceId": "<FX1_DEVICE_ID>",
  "deviceToken": "<FX1_DEVICE_TOKEN>"
}
```

### `status` response body (exact fields)

```json
{
  "overall": "ready",
  "mind": "available",
  "brain": "available",
  "providers": {
    "deterministic": "available",
    "ollama": "unavailable",
    "gemini": "not_configured",
    "openai": "not_configured",
    "anthropic": "not_configured",
    "cerebras": "not_configured",
    "altare": "disabled"
  },
  "heart": "authorized",
  "device": { "enrolled": true, "authorized": true },
  "whiteHacker": "authenticated",
  "ear": "unverified",
  "eyes": "unverified",
  "mouth": "unverified",
  "sentinel": "unverified",
  "recent": [
    { "timestamp": "2026-12-26T10:00:00.000Z", "action": "centre:status", "outcome": "success" }
  ]
}
```

Validation (WHITE HACKER adapter): the exact top-level field set is required. `overall` is `ready` or `degraded`. `mind`/`brain` and every `providers` value are one of `available`, `unavailable`, `not_configured`, `disabled`, `unverified`. `heart` is `authorized`, `whiteHacker` is `authenticated`, `device` is exactly `{ enrolled: true, authorized: true }`, `ear`/`eyes`/`mouth`/`sentinel` are `unverified`. `recent` holds at most 10 exact `{ timestamp, action, outcome }` entries; `timestamp` must parse, `action` is an identifier token and `outcome` is a bounded lowercase token such as `success`, `allowed`, `denied` or `error` (SHADOWCORE also emits `conflict`, `duplicate`, `invalid` and `unavailable`). Anything else — including the legacy provisional `{ version, requestId, status, commands, checkedAt }` shape — is `contract_mismatch`.

### `commands` request body (exact fields)

```json
{
  "accountId": "fx1_<64 hex>",
  "deviceId": "<FX1_DEVICE_ID>",
  "deviceToken": "<FX1_DEVICE_TOKEN>",
  "command": "verify-device"
}
```

`command` must be exactly `verify-device`; any other value is rejected as `unsupported_command` before anything is signed. `targetDeviceId` is a WHITE HACKER account-scoped target validated locally and is **not** sent.

### `commands` response body (exact fields)

```json
{ "command": "verify-device", "verified": true }
```

Validation: the exact field set is required, `command` must equal the request command and `verified` must be `true`. Any other shape (including the legacy provisional `{ version, commandId, outcome, reason, checkedAt }`) is `contract_mismatch`. SHADOWCORE returns non-200 statuses on failure; a `200` with `verified: false` is malformed and never treated as success.

## Device verification semantics

A successful `verify-device` proves only that the calling WHITE HACKER deployment's FX1 device credential is valid. The WHITE HACKER route keeps the four facts separate in its response `verification` object:

| Field | Meaning |
| --- | --- |
| `ownerAuthorizedRegistryRecord` | The target device is in the WHITE HACKER registry, belongs to the verified owner account and is owner-authorized and not revoked. Local precondition, not a SHADOWCORE claim. |
| `shadowcoreHeartAuthorization` | SHADOWCORE HEART verified the service identity, the `devices:read` owner scope and the signed owner assertion. |
| `deviceCredentialVerification` | SHADOWCORE verified the calling deployment's `accountId`/`deviceId`/`deviceToken` credential. |
| `physicalConnectivity` | Always `not_verified`. The Command Centre contract has no hardware-connection probe; a device must complete an authorized device connection before it can be shown as online. `physicalConnectivityNote` states this to callers. |

The status probe likewise includes `verification.deviceCredentialVerification: "verified"`, `verification.shadowcoreHeartAuthorization: "authorized"` and `verification.physicalConnectivity: "not_verified"`. A registry record, HEART authorization or credential verification is never rendered as "online".

## Error mapping

| Adapter state | HTTP | Meaning |
| --- | --- | --- |
| `disabled` | 503 | `SHADOWCORE_COMMAND_CENTRE_ENABLED=true` is not set. |
| `not_configured` | 503 | Service channel or FX1 device credential is missing. |
| `configuration_error` | 503 | A configured value is invalid, no verified owner session was available, or SHADOWCORE answered `426` (HTTPS required). |
| `authentication_failed` | 502 | SHADOWCORE answered `401` (invalid service/device credential or replayed nonce). |
| `permission_denied` | 403 | SHADOWCORE answered `403` (owner/scope denial, or missing `service:status:read`). |
| `endpoint_not_found` | 502 | SHADOWCORE answered `404` (contract not deployed). |
| `invalid_request` | 400 | SHADOWCORE answered `400` (rejected body, e.g. an unknown field or wrong command). |
| `rate_limited` | 429 | SHADOWCORE answered `429` (per-key fixed-minute limit). |
| `request_rejected` / `upstream_error` | 502 | Other 4xx / 5xx from SHADOWCORE. |
| `service_unavailable` | 503 | Transport failure, timeout (`408`/`504`/deadline) or `503`. |
| `contract_mismatch` | 502 | Response was not JSON or did not match the exact PR #14 shape. |
| `unsupported_command` / `invalid_target` | 400 | Rejected locally before signing. |
| `audit_unavailable` | 503 | Required intent or result audit could not be stored; no result accepted. |

Upstream error bodies are generic (`{"error":"Command Centre request rejected."}` / `{"error":"Rate limited."}`) and are never copied into WHITE HACKER responses, logs or audit details.

## Owner authorization chain (POST)

Owner authentication stays in WHITE HACKER; SHADOWCORE HEART independently verifies the assertion.

1. Same-origin request and verified WHITE HACKER owner session (`requireOwner`). A browser-supplied account id, owner email, device token, signature or permission is ignored.
2. Input validation: allowlisted command and a UUID target device id.
3. Integration readiness gate: disabled / not configured / invalid configuration return `503` with no SHADOWCORE request.
4. Fresh owner reauthentication (`command_centre:verify_device`) bound to the session reference — `403 reauthRequired` without it.
5. Server-side owner recognition from the verified session.
6. Server-derived deployment identity (`FX1_DEVICE_ID`) and account identity (`FX1_ACCOUNT_ID`).
7. Account-scoped target device lookup (`getDeviceForOwner`) and target authorization (`evaluateCommandCentreTarget`: `cross_account`, `device_revoked`, `device_not_authorized`).
8. SHADOWCORE HEART verification of the service identity and `devices:read` owner permission (`authorizeOwnerHeartAccess`) with a fresh signed owner assertion.
9. **Required intent audit** (`fx1_audit_events`, category `shadowcore`, action `command_centre_command`, outcome `intent`). If it fails, the signed command is not sent and the route answers `503 audit_unavailable`.
10. One signed Command Centre command (`verify-device`).
11. **Post-command recheck**: session still active for the same reference and target device still owner-authorized. A change returns `409` and discards the result — it can never be reported as accepted.
12. **Required result audit** (outcome `verified`). If it fails, the route answers `503 audit_unavailable` and never returns an accepted result.
13. `200` accepted response with the separated `verification` facts.

### Audit policy

- Required (fail closed, `503 audit_unavailable`): the intent audit before the upstream command and the result audit after a passed recheck.
- Best-effort (cannot lead to an accepted result): refusal/failure audits — `fresh_auth_required`, `owner_not_recognized`, `denied:<code>`, `heart_failed:<state>`, `command_failed:<state>`, `recheck_failed`.
- Audit detail only ever contains `command`, local `commandId`, `targetDeviceId`, `scope`, `state`/`reason`/`code` and the verification booleans. It never contains device tokens, private keys, signatures, assertions or raw upstream bodies.

## Enabling (only after SHADOWCORE PR #14 is merged and a staging host is verified)

1. Confirm the merged SHADOWCORE endpoints match PR #14 at `4d2c19d` (field allowlist, responses, permissions, rate limits) and run the cross-repository contract test against that checkout.
2. Grant the WHITE HACKER service key `service:status:read` and HEART `devices:read` in SHADOWCORE.
3. Enroll the deployment as an FX1 device (`FX1_DEVICE_ID`, `FX1_DEVICE_TOKEN`, `FX1_ACCOUNT_ID`).
4. Set `SHADOWCORE_COMMAND_CENTRE_ENABLED=true` in the target environment only after the above verify. The flag is environment-only and defaults to disabled.

## Tests

- `tests/shadowcore-command-centre.test.ts` — readiness/disabled-by-default, exact PR #14 request bodies, strict response validation and contract mismatch (including rejection of the legacy provisional shape), error mapping, device-verification semantics, allowlist/target validation, HEART permission checks, account isolation, redaction, and route-level anonymous/cross-origin/fresh-auth/disabled enforcement.
- `tests/shadowcore-command-centre-executor.test.ts` — audit persistence failure before and after the upstream command (no accepted result), recheck failures (session change / revoked device / cross-account), owner recognition failure, HEART denial, upstream timeout, secret-free audit.
- `tests/shadowcore-command-centre-contract.test.ts` — HTTP contract tests against a fixture server that mirrors SHADOWCORE PR #14 `server/commandCentre.ts` exactly (field allowlist, `401/403/400/429` semantics, replay/expiry/scope), plus an opt-in cross-repository run against a real SHADOWCORE PR #14 checkout via `SHADOWCORE_PR14_CHECKOUT`.
