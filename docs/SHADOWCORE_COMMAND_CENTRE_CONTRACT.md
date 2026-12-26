# WHITE HACKER ↔ SHADOWCORE Command Centre adapter (PROPOSED — NOT CONNECTED)

> **Status: unverified provisional contract, disabled by default.**
> WHITE HACKER does **not** claim the two systems are connected. As of 2026-12-26 the SHADOWCORE repository contains no implementation, documentation or open pull request for either Command Centre endpoint (audit details below). The WHITE HACKER adapter only becomes able to send a request when an operator explicitly sets `SHADOWCORE_COMMAND_CENTRE_ENABLED=true` together with a valid signed service channel and FX1 device credential. Every SHADOWCORE response is validated strictly against the provisional shapes below; anything unexpected is reported as `contract_mismatch` and never interpreted.

## SHADOWCORE contract audit (2026-12-26)

Searched for `command-centre`, `commandCentre`, `verify-device` and `integrations/white-hacker`:

- Local SHADOWCORE checkout `feature/shared-ai-engine-white-hacker` @ `5be026f` — 0 Command Centre matches.
- SHADOWCORE remote `main` @ `e5f0ed1` (GitHub tree) — 0 matches.
- All 13 SHADOWCORE remote branches and open pull requests #1, #4 and #12 — 0 matches.
- GitHub code search in `Fx1cryptos/shadow-core` for `command-centre` — 0 results.

The only related work is SHADOWCORE PR #13 (`Add HEART owner authorization and WHITE HACKER interoperability`, merged), which established the owner-session concept WHITE HACKER already uses; it does not add Command Centre endpoints.

**Missing SHADOWCORE dependency:** a SHADOWCORE pull request must add `POST /api/integrations/white-hacker/v1/command-centre/status` and `POST /api/integrations/white-hacker/v1/command-centre/commands`, HEART verification of the signed owner assertion on both, and permission gating for `verify-device`. Until that is deployed and its actual request/response contract is confirmed, treat the shapes below as provisional.

## Proposed endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/integrations/white-hacker/v1/command-centre/status` | Command Centre availability and permitted commands for the mapped owner account/device. |
| POST | `/api/integrations/white-hacker/v1/command-centre/commands` | Send one allowlisted command. Currently the only permitted command is `verify-device`. |

Both requests carry the existing `FX1-SERVICE-REQUEST-V1` signature headers (`X-FX1-Service-ID`, `X-FX1-Key-ID`, `X-FX1-Timestamp`, `X-FX1-Nonce`, `X-FX1-Signature`) and a fresh `X-FX1-Owner-Assertion: FX1-OWNER-SESSION-V1` bound to the same nonce, with the single owner scope `devices:read`. Each request uses a fresh nonce, a 3-second deadline and rejects redirects. Contract version string: `FX1-COMMAND-CENTRE-V1`.

### Proposed `status` request body

```json
{
  "version": "FX1-COMMAND-CENTRE-V1",
  "requestId": "<uuid>",
  "accountId": "fx1_<64 hex>",
  "deviceId": "<FX1_DEVICE_ID>",
  "deviceToken": "<FX1_DEVICE_TOKEN>"
}
```

### Proposed `status` response body

```json
{
  "version": "FX1-COMMAND-CENTRE-V1",
  "requestId": "<same uuid>",
  "status": "available",
  "commands": ["verify-device"],
  "checkedAt": "2026-12-26T10:00:00.000Z"
}
```

Validation: `version` and `requestId` must echo; `status` must be `available`, `degraded` or `unavailable`; `commands` must be an array of strings (unknown commands are filtered out against the WHITE HACKER allowlist); `checkedAt` is optional and must parse as a timestamp. Extra upstream fields are discarded.

### Proposed `commands` request body

```json
{
  "version": "FX1-COMMAND-CENTRE-V1",
  "commandId": "<uuid>",
  "command": "verify-device",
  "accountId": "fx1_<64 hex>",
  "deviceId": "<FX1_DEVICE_ID>",
  "deviceToken": "<FX1_DEVICE_TOKEN>",
  "targetDeviceId": "<owner-authorized WHITE HACKER device uuid>"
}
```

`command` must be exactly `verify-device`; any other value is rejected as `unsupported_command` before a request is signed. `targetDeviceId` must be an identifier-shaped string. The FX1 `deviceId` / `deviceToken` credential identifies the calling deployment, and the owner assertion binds `accountId` and `deviceId` (matching the request body) to the verified WHITE HACKER owner session.

### Proposed `commands` response body

```json
{
  "version": "FX1-COMMAND-CENTRE-V1",
  "commandId": "<same uuid>",
  "command": "verify-device",
  "outcome": "verified",
  "verified": true,
  "reason": "Device matches the enrolled FX1 device record.",
  "checkedAt": "2026-12-26T10:05:00.000Z"
}
```

Validation: `version`, `commandId` and `command` must echo the request; `outcome` must be `verified`, `rejected` or `pending`; `verified` must be a boolean; `reason` is optional text bounded to 120 characters with control characters stripped; `checkedAt` is optional. Any other shape or echo mismatch is `contract_mismatch`. Upstream fields other than the allowlisted ones (including any `deviceToken`, signature or debug data) are never returned or logged.

## WHITE HACKER implementation

- `lib/shadowcore-command-centre.ts` — server-only adapter: readiness evaluation, allowlist, proposed-payload construction, strict response validation and the account-scoped target check.
- `lib/shadowcore-client.ts` — `callShadowcoreCommandCentre` signs the two POST requests and attaches the nonce-bound owner assertion (`devices:read`).
- `app/api/shadowcore/command-centre/route.ts` — owner-only routes:
  - `GET /api/shadowcore/command-centre` — reports readiness, the provisional contract descriptor and (only when ready) the signed status probe result. When disabled it never contacts SHADOWCORE.
  - `POST /api/shadowcore/command-centre` — `{ "command": "verify-device", "deviceId": "<device uuid>" }`.
- `fresh authorization` purpose `command_centre:verify_device` (`lib/owner-fresh-auth-shared.ts`), plus a diagnostics capability descriptor that marks the contract `exposed: false`.

### Owner authorization chain (POST)

1. Same-origin check and verified WHITE HACKER owner session (`requireOwner`).
2. Input validation: allowlisted command and a UUID device id. Owner email, account id, device token or scope in the request body are ignored.
3. Integration readiness gate: disabled / not configured / invalid configuration return `503` with no SHADOWCORE request.
4. Fresh owner authorization (`command_centre:verify_device`) bound to the session reference — `403 reauthRequired` without it.
5. Server-side owner recognition and account-scoped device lookup (`getDeviceForOwner`), so a device owned by another account is simply "not found"; the pure target check also denies `cross_account`, `device_revoked` and `device_not_authorized`.
6. SHADOWCORE HEART verification of the service identity and the `devices:read` owner permission (`authorizeOwnerHeartAccess`), carrying a signed, nonce-bound owner assertion.
7. One signed Command Centre command through the adapter.
8. Authorization recheck: session still active for the same reference and device still owner-authorized; a change during the command discards the result (`409`).
9. Audit record (`fx1_audit_events`, category `shadowcore`, action `command_centre_command`) with command, command id, scope and outcome — never credentials, signatures or assertions.

Owner authentication stays in WHITE HACKER; SHADOWCORE HEART must still independently verify the assertion signature, nonce binding, expiry, account/device binding, grant and scope. WHITE HACKER does not treat the assertion as authority by itself.

### Error mapping

| Adapter state | HTTP | Meaning |
| --- | --- | --- |
| `disabled` | 503 | `SHADOWCORE_COMMAND_CENTRE_ENABLED=true` is not set. |
| `not_configured` | 503 | Service channel or FX1 device credential is missing. |
| `configuration_error` | 503 | A configured service-channel or device value is invalid, or no verified owner session was available. |
| `authentication_failed` | 502 | SHADOWCORE rejected the WHITE HACKER service identity. |
| `permission_denied` | 403 | SHADOWCORE HEART denied `devices:read`. |
| `endpoint_not_found` | 502 | SHADOWCORE does not expose the Command Centre contract (expected until the SHADOWCORE PR deploys). |
| `contract_mismatch` | 502 | Response was not valid JSON or did not match the provisional contract. |
| `invalid_request` / `unsupported_command` / `invalid_target` | 400 | Request was rejected as invalid. |
| `rate_limited` | 429 | SHADOWCORE rate limited the call. |
| `service_unavailable` / `request_rejected` / `upstream_error` | 503 / 502 / 502 | Transport, rejection or upstream server error. |

## Enabling (only after SHADOWCORE ships and confirms the contract)

1. Confirm the merged SHADOWCORE pull request endpoints, exact request/response bodies, the owner scope/permission required for `verify-device`, and the command idempotency/outcome semantics. Update `lib/shadowcore-command-centre.ts` and this document if the real contract differs from the provisional shapes above (and flip the contract descriptor only when verified).
2. Grant the WHITE HACKER service key permission `devices:read` in SHADOWCORE (re-provision the key if needed).
3. Enroll the deployment as an FX1 device and configure `FX1_DEVICE_ID`, `FX1_DEVICE_TOKEN`, `FX1_ACCOUNT_ID` (existing values apply).
4. Set `SHADOWCORE_COMMAND_CENTRE_ENABLED=true` in the target environment only after the above verify. There is no portal-store toggle; the flag is environment-only and defaults to disabled.

## Tests

`tests/shadowcore-command-centre.test.ts` covers: disabled-by-default readiness and secret-free output; readiness states; proposed-contract descriptor; signed request verification (`FX1-SERVICE-REQUEST-V1`), owner assertion signature/scope/account/device/nonce binding, 60-second expiry and replay rejection; strict status and command response validation, echo mismatch and error mapping; allowlist and target validation; HEART permission checks; account isolation and device status checks; sanitized reasons; redaction of tokens, signatures, keys and upstream debug fields; and route-level anonymous/cross-origin/disabled/fresh-auth enforcement.
