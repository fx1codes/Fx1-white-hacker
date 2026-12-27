# WHITE HACKER ↔ SHADOWCORE integration

WHITE HACKER is the only human entry point. SHADOWCORE (`https://github.com/Fx1cryptos/shadow-core`) remains a separately hosted application with its own database and its own administrator. The two systems share nothing except a signed server-to-server HTTP channel.

## Trust path

```
owner browser session (WHITE HACKER cookie)
  -> WHITE HACKER server (/api/shadowcore/diagnostics, /api/ai/chat, /api/learning)
  -> SHADOWCORE HEART verification (auth/verify: service identity + required owner scope)
  -> Ed25519 signed service request (FX1-SERVICE-REQUEST-V1)
     + short-lived, nonce-bound owner-session assertion (X-FX1-Owner-Assertion, FX1-OWNER-SESSION-V1)
  -> SHADOWCORE HEART validation (service auth + owner assertion when supported)
  -> independent authorisation per endpoint permission
  -> BRAIN reasoning / MIND approved retrieval
  -> signed response back to WHITE HACKER
```

The owner-session assertion format, scopes, mapping and revocation propagation endpoint are specified in [`OWNER_SESSION_HEART_CONTRACT.md`](OWNER_SESSION_HEART_CONTRACT.md).

The private signing key and all service credentials stay in the WHITE HACKER server runtime. Browser requests never carry them, and responses never include signatures or keys.

## Server configuration

| Variable | Purpose |
| --- | --- |
| `SHADOWCORE_ORIGIN` | HTTPS origin of the SHADOWCORE deployment (origin only, no path or credentials). Plain HTTP is accepted only for loopback with `NODE_ENV=development` and `SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV=true`. |
| `SHADOWCORE_SERVICE_KEY_ID` | Key ID provisioned in SHADOWCORE for the WHITE HACKER service key. |
| `SHADOWCORE_SERVICE_PRIVATE_KEY` | Ed25519 private key (PKCS#8 PEM). Server-only. |
| `FX1_DEVICE_ID`, `FX1_DEVICE_TOKEN` | Device credential required for BRAIN queries and learning endpoints. Enroll the deployment as an FX1 device in SHADOWCORE through an operator. |
| `FX1_ACCOUNT_ID` | Optional pinned `fx1_<64 hex>` account identifier. |

The canonical signing format is implemented in `lib/shadowcore-client.ts`:

```
FX1-SERVICE-REQUEST-V1 | white-hacker | keyId | METHOD | originalUrl | unixTimestamp(10 digits) | nonce | sha256(rawBody)
```

Each request uses a fresh nonce and a 3-second deadline. Redirects are rejected.

## Configuration workflow

`Settings & integrations` → **Activation checklist** validates every field against the contract before use and reports the exact issue for any invalid or missing value (for example a non-UUID `FX1_DEVICE_ID`, a device token outside 43-128 `[A-Za-z0-9_-]` characters, or an HTTP origin in production). It never returns, logs or bundles secret values.

1. Generate the Ed25519 signing key locally: `pnpm shadowcore:keygen [keyId]`. Copy `SHADOWCORE_SERVICE_PRIVATE_KEY` only into server-side storage and give the printed public key to a SHADOWCORE administrator.
2. Provision the public key in SHADOWCORE: `POST /api/settings/service-integrations/white-hacker/keys` as a SHADOWCORE administrator with `{ keyId, publicKeyPem, expiresAt }` (expiry at most 365 days). SHADOWCORE grants the service permissions when the key is created.
3. Set `SHADOWCORE_ORIGIN` and `SHADOWCORE_SERVICE_KEY_ID` (and `SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV=true` only for loopback development).
4. Enroll this deployment as an FX1 device through its FX1 account owner in SHADOWCORE and set `FX1_DEVICE_ID`, `FX1_DEVICE_TOKEN` and (optionally) `FX1_ACCOUNT_ID`. Service-initiated enrollment is denied by SHADOWCORE (HTTP 403).
5. Run a probe. HEART service validation, service status and MIND learning storage must each verify. BRAIN readiness is reported from the `/capabilities` declaration and additionally requires the FX1 device credential.

Configuration values come from one of two server-side sources:

- **Environment variables** (`SHADOWCORE_*`, `FX1_DEVICE_*`, `FX1_ACCOUNT_ID`, `FX1_ENGINE_URL`, `FX1_LOCAL_API_TOKEN`). Always authoritative.
- **Encrypted portal store** (`POST /api/shadowcore/config`, `fx1_shadowcore_config`): fills only fields the environment leaves empty. Values are encrypted with AES-256-GCM using an HKDF-SHA256 key derived from `FX1_SESSION_SECRET`; the API returns only per-field presence/validity and the public key for provisioning. `DELETE /api/shadowcore/config` clears the stored values. Every save and clear is written to the audit log (field names only).

If `FX1_SESSION_SECRET` is absent the portal store is disabled and the checklist says so; environment configuration still works.

### Activation checklist

`Settings & integrations` → **SHADOWCORE activation** shows a nine-step checklist derived from the validated configuration and the last signed probe (`activationChecklist` on `/api/shadowcore/diagnostics` and `/api/shadowcore/config`). Each step is `Complete`, `Action required`, `Blocked` or `Not verified yet` and records whether it was satisfied by configuration, a signed probe or the revocation queue:

1. **Private key configured** — `SHADOWCORE_SERVICE_PRIVATE_KEY` is a valid Ed25519 PKCS#8 PEM (the derived public key fingerprint is shown; private material is never returned).
2. **Service key ID configured** — `SHADOWCORE_SERVICE_KEY_ID` matches the SHADOWCORE key ID pattern.
3. **Public key registered in SHADOWCORE** — completed only after HEART accepts a real signed request for the configured key ID.
4. **Service identity authenticated** — HEART authenticated the `white-hacker` service identity with a valid `FX1-SERVICE-REQUEST-V1` signature.
5. **HEART verified** — HEART `auth/verify` returned the mandatory scopes (`service:verify`, `service:status:read`).
6. **BRAIN authorized** — HEART grants `brain:query`, the FX1 device credential has valid format, and the signed `/capabilities` declaration is verified. The probe never triggers inference.
7. **MIND available** — the signed `learning/status` probe verified MIND learning storage.
8. **Device enrolled** — `FX1_DEVICE_ID` and `FX1_DEVICE_TOKEN` are configured with valid formats (enrollment itself is approved by the FX1 account owner in SHADOWCORE; the first device-authorized BRAIN/MIND call proves it end to end).
9. **Revocations synchronized** — no revocation is pending or failed in the outbox; queued records stay pending until SHADOWCORE confirms delivery.

Configuration-only steps (1, 2, 8) can complete locally. Every SHADOWCORE-facing step (3–7, 9) stays `Not verified yet`, `Action required` or `Blocked` until a real signed request returns the expected response — the checklist never reports SHADOWCORE as connected before then.

### Importing the generated service identity

The generated key ID is `white-hacker-5682645665f0`. Its matching private key file stays outside the repository on the owner's Windows computer (`C:\Users\User\SHADOWCORE-WHITE-HACKER-KEYS\service-private.pem`). Never send the private key through chat, source control, logs, API responses or browser bundles.

`scripts/import-shadowcore-key.mjs` (`pnpm shadowcore:import-key`) validates the key file locally, derives the public key and fingerprint, optionally verifies the public/private pair against a public key PEM, and writes `SHADOWCORE_SERVICE_KEY_ID` and `SHADOWCORE_SERVICE_PRIVATE_KEY` into a git-ignored local env file. The private key value is never displayed.

Copy/paste procedure in PowerShell on the Windows computer that holds the key (from the WHITE HACKER repository root; adjust the path):

```powershell
Set-Location C:\path\to\Fx1-white-hacker
$keys = Join-Path $env:USERPROFILE 'SHADOWCORE-WHITE-HACKER-KEYS'
$keyFile = Join-Path $keys 'service-private.pem'

# 1) Validate the key and check the public/private pair against service-public.pem.
#    Omit the --public-key-file line if that file is not in the keys folder.
node .\scripts\import-shadowcore-key.mjs `
  --key-file $keyFile `
  --key-id 'white-hacker-5682645665f0' `
  --public-key-file (Join-Path $keys 'service-public.pem')

# 2) Import into the git-ignored local .env.local. The private key is never displayed.
node .\scripts\import-shadowcore-key.mjs `
  --key-file $keyFile `
  --key-id 'white-hacker-5682645665f0' `
  --target-env .\.env.local

# 3) Restrict the local env file to the current Windows user.
icacls .\.env.local /inheritance:r /grant:r "$($env:USERNAME):(R,W)"
```

Then add the non-secret values to the same `.env.local`: `SHADOWCORE_ORIGIN=https://<shadowcore-host>` and, after the FX1 account owner enrolls the deployment in SHADOWCORE, `FX1_DEVICE_ID`, `FX1_DEVICE_TOKEN` and optionally `FX1_ACCOUNT_ID`. Restart `pnpm dev` and run a probe.

Session-only alternative (nothing written to disk; visible to this user's processes until the terminal closes):

```powershell
$env:SHADOWCORE_SERVICE_KEY_ID = 'white-hacker-5682645665f0'
$env:SHADOWCORE_SERVICE_PRIVATE_KEY = Get-Content -Raw -LiteralPath "$env:USERPROFILE\SHADOWCORE-WHITE-HACKER-KEYS\service-private.pem"
```

Portal alternative: in `Settings & integrations` → **SHADOWCORE activation** → **Configure from the portal**, paste the PEM into *Ed25519 signing private key (PKCS#8 PEM)*, leave the key ID field valid and save. Values are encrypted server-side with AES-256-GCM (HKDF key from `FX1_SESSION_SECRET`) and environment variables remain authoritative over the portal store. Only do this against a server you control; never paste the key into chat.

Do not write the private key to `.env.example` or any other tracked file — the import script refuses to do so.

### Configuring the same credential on Vercel later

No production changes are made as part of preparation. When activation on Vercel is approved, configure the same values as server-only Vercel environment variables (Project → Settings → Environment Variables, mark them **Sensitive**, Production and Preview):

- `SHADOWCORE_ORIGIN`, `SHADOWCORE_SERVICE_KEY_ID`, `SHADOWCORE_SERVICE_PRIVATE_KEY`
- `FX1_DEVICE_ID`, `FX1_DEVICE_TOKEN` and optionally `FX1_ACCOUNT_ID`

Or from PowerShell with the Vercel CLI, piping the file so the private key is never printed:

```powershell
vercel env add SHADOWCORE_SERVICE_KEY_ID production
Get-Content -Raw -LiteralPath "$env:USERPROFILE\SHADOWCORE-WHITE-HACKER-KEYS\service-private.pem" | vercel env add SHADOWCORE_SERVICE_PRIVATE_KEY production
```

`vercel env pull` can load those variables into the git-ignored `.env.local` on a developer machine. Environment variables override the encrypted portal store, so keep the same credential in only one authoritative source per deployment; do not save it to both. Vercel's build and server runtimes never expose these variables to the browser.

## Revocation delivery

Revocations are written locally first (`fx1_shadowcore_revocations`), deduplicated by idempotency key, and delivered only to the documented SHADOWCORE owner-session revocation endpoint. A record becomes `delivered` only after a 2xx confirmation; transient failures and `404` (endpoint not deployed) keep it `pending` and retryable; `401` stays pending so a key rotation does not strand it. SHADOWCORE `5be026f` does not expose that endpoint, so owner-session and remembered-device records remain queued. `/learning/devices/revoke` targets devices enrolled in the SHADOWCORE FX1 account and is not used for WHITE HACKER local devices.

## Local Python engine

The engine (`python -m engine`) binds to `127.0.0.1:8765` and is optional — nothing in the SHADOWCORE channel depends on it. `/api/engine/status` performs the bearer-authenticated health check against `FX1_ENGINE_URL` (default `http://127.0.0.1:8765`, or an HTTPS origin explicitly listed in `FX1_ENGINE_TRUSTED_ORIGINS` for an external runtime) using `FX1_LOCAL_API_TOKEN`, both of which may also be stored in the encrypted portal store. The engine URL is pinned to the loopback host or that explicit trusted-origin allowlist; `FX1_LOCAL_API_TOKEN` is never sent to an arbitrary HTTPS origin. Changing the engine URL or token is a sensitive owner operation that requires fresh re-authorization, and is audited. Failures return a diagnosis code instead of a bare "unavailable":

| Code | Meaning |
| --- | --- |
| `engine_token_missing` | `FX1_LOCAL_API_TOKEN` is not configured. |
| `engine_token_invalid` | The token is a placeholder or fails the format check. |
| `engine_url_invalid` | `FX1_ENGINE_URL` is not a loopback origin or an HTTPS origin in `FX1_ENGINE_TRUSTED_ORIGINS`. |
| `external_runtime_required` | The configured origin is loopback but the app is running on Vercel, which cannot host the process. |
| `engine_auth_rejected` | The engine rejected the configured bearer token. |
| `engine_unreachable` | Two connection attempts failed. |

The engine is never simulated as available, and no unauthenticated execution endpoint is exposed.

## Endpoints used by WHITE HACKER

| Method | Path | Permission | Used for |
| --- | --- | --- | --- |
| GET | `/api/integrations/white-hacker/v1/auth/verify` | `service:verify` | HEART validation of the service identity and granted permissions. |
| GET | `/api/integrations/white-hacker/v1/status` | `service:status:read` | Availability + freshness-checked timestamp (90 s window). |
| GET | `/api/integrations/white-hacker/v1/capabilities` | `service:status:read` | Declared shared-engine capabilities and explicitly unavailable modules. A declaration, not a provider live probe. |
| GET | `/api/integrations/white-hacker/v1/learning/status` | `service:status:read` | Governed MIND learning storage state. |
| POST | `/api/integrations/white-hacker/v1/brain/query` | `brain:query` | AI workstation answers (requires device credential). SHADOWCORE signs Brain responses as a single JSON document; WHITE HACKER does not claim streaming. Cancelling in the UI aborts the browser request and stops waiting; it does not recall an already accepted upstream call. |
| POST | `/api/integrations/white-hacker/v1/learning/read` | `learning:read` | Approved knowledge snapshot (requires device credential). |
| POST | `/api/integrations/white-hacker/v1/learning/records/lesson` | `learning:write` | Propose a lesson. |
| POST | `/api/integrations/white-hacker/v1/learning/observations` | `observations:write` | Propose an owner observation. |
| POST | `/api/integrations/white-hacker/v1/learning/feedback` | `feedback:write` | Submit feedback / correction. |
| POST | `/api/integrations/white-hacker/v1/learning/records/:recordId/review` | `learning:review` | Approve or reject a proposed record. Never authorizes deletion. |
| POST | `/api/integrations/white-hacker/v1/learning/records/:recordId/delete` | `learning:delete` | Irreversible deletion (SHADOWCORE PR #15, not yet merged into SHADOWCORE `main`). Explicit-only permission: never default, never inherited by existing/default keys, never inferred from `learning:review`. WHITE HACKER fails closed when the SHADOWCORE deployment does not expose it. |
| POST | `/api/integrations/white-hacker/v1/learning/devices/revoke` | `devices:manage` | Revoke an FX1 device. |
| POST | `/api/integrations/white-hacker/v1/learning/devices/register` | `devices:manage` | **Not usable by services.** SHADOWCORE answers 403: device enrollment requires independent account approval. |

## Irreversible learning deletion (explicit `learning:delete` permission)

SHADOWCORE PR #15 moved `POST /api/integrations/white-hacker/v1/learning/records/:recordId/delete` to a dedicated HEART permission, `learning:delete`. WHITE HACKER implements its side of that contract while staying fail-closed if the SHADOWCORE deployment has not merged PR #15 yet.

**Owner grant workflow (`Settings & integrations` → Requested owner permissions).** Permissions stay distinct: `learning:read` (read approved knowledge), `learning:write` (propose lessons), `learning:review` (approve/reject proposals) and `learning:delete` (irreversible deletion) are listed separately with their access level.

- `learning:delete` is an explicit-only opt-in. It is not in `DEFAULT_REQUESTED_PERMISSIONS`, is never added automatically, and a saved list that does not contain it stays without it. The portal shows it in a separate warning block that is unchecked by default.
- Granting or revoking `learning:delete` requires fresh owner authorization bound to `shadowcore:delete_permission` (`X-FX1-Owner-Reauth`). The request is recorded as `learning_delete_permission_granted` or `learning_delete_permission_revoked` in `fx1_audit_events` (category `shadowcore`), together with the refusal audit when the fresh grant is missing. Clearing the portal configuration revokes a stored `learning:delete` grant only with the same fresh authorization.
- Requesting the permission in WHITE HACKER does not grant it in SHADOWCORE. Only an FX1 account owner may provision an account-scoped WHITE HACKER service key whose explicit `permissions` array includes `"learning:delete"` (SHADOWCORE PR #15). Existing keys and default (unscoped) keys do not inherit it, so a key provisioned before this change keeps failing closed until it is rotated with the explicit permission.

**Delete workflow (`Memory & intelligence` → Training Centre).** The knowledge list shows the service permission status for `learning:read`, `learning:review` and `learning:delete` separately. Deleting a record:

1. Requires `learning:delete` to be reported as granted to the service key by HEART `/auth/verify`; otherwise the delete control is disabled and explains why.
2. Requires a fresh owner authorization grant bound to `learning:record_delete`.
3. Asks SHADOWCORE HEART to verify the `learning:delete` scope with a signed, nonce-bound `FX1-OWNER-SESSION-V1` assertion. HEART must confirm the service permission **and** the owner grant for this session; `learning:review` alone is denied with `403` and no delete request is sent.
4. Writes a required intent audit (`learning_record_delete`, outcome `intent`) before the signed request leaves WHITE HACKER. If the audit cannot be stored the delete is not sent (`503 audit_unavailable`).
5. Sends `POST /api/integrations/white-hacker/v1/learning/records/:recordId/delete` with the FX1 device credential in the body and the `learning:delete` owner assertion. Only `{ "deleted": true }` is reported as success; the result is audited (`deleted`, `delete_failed:<state>` or a refusal outcome).

A revoked key, a revoked owner grant, a missing fresh authorization or an unavailable audit store never results in a deletion. The SHADOWCORE delete endpoint itself is only present in SHADOWCORE PR #15; against a SHADOWCORE deployment without it the route answers `404`-mapped `endpoint_not_found` and never claims the record was deleted.

## Command Centre adapter (aligned with SHADOWCORE PR #14, disabled by default)

A WHITE HACKER-side adapter is aligned with the SHADOWCORE Command Centre implementation in `Fx1cryptos/shadow-core` PR #14 (commit `7182221`, explicit `FX1-COMMAND-CENTRE-V1` envelope): `POST /api/integrations/white-hacker/v1/command-centre/status` and `POST /api/integrations/white-hacker/v1/command-centre/commands`, permitting only `verify-device`. The adapter always sends the complete V1 envelope; `commands` carries the selected WHITE HACKER workstation UUID as `targetDeviceId`, and SHADOWCORE HEART independently resolves that target against its grants and enrollments and returns `commandId`/`verified`/`outcome`. The legacy deployment-only envelope is never sent and legacy response shapes are rejected. It is verified against source-aligned fixtures (not a live staging backend) and stays disabled unless `SHADOWCORE_COMMAND_CENTRE_ENABLED=true` is set together with a valid service channel and FX1 device credential. The owner-only routes are `GET`/`POST /api/shadowcore/command-centre`; sending a command requires fresh owner authorization (`command_centre:verify_device`), account-scoped device ownership, HEART verification of the `devices:read` owner assertion, and a fail-closed audit policy (required intent and result audits answer `503 audit_unavailable` on failure; a failed recheck returns `409`). A rejected target binding is denied (`403 target_rejected`) and never reported as accepted; successful authorization never claims physical device connectivity. See [`SHADOWCORE_COMMAND_CENTRE_CONTRACT.md`](SHADOWCORE_COMMAND_CENTRE_CONTRACT.md) for the exact PR #14 shapes, error mapping and enablement checklist.

## Not exposed to the signed service channel

- Per-organ health (`GET /api/health`) is operator-session only, so WHITE HACKER does not display HEART/BRAIN/MIND/EYES/EARS/MOUTH/SENTINEL subsystem health.
- Provider lists, readiness and spending limits inside SHADOWCORE.
- SENTINEL alerts and telemetry: no signed endpoint exists yet; the SENTINEL workspace reports "feed not connected" and only lists local security signals.
- Per-device HEART authorisation for personal devices: approvals are recorded as local owner decisions and labelled `HEART: not available`.
- SHADOWCORE-side owner assertion enforcement and the revocation endpoint: WHITE HACKER issues `FX1-OWNER-SESSION-V1` assertions on privileged calls and queues revocations, but the current SHADOWCORE branch (`feature/shared-ai-engine-white-hacker`, `5be026f`) does not consume the assertion or expose `POST /api/integrations/white-hacker/v1/owner/session/revocations` yet. The portal marks the revocation capability as not exposed and reports queue status.
- Command Centre endpoints (`/api/integrations/white-hacker/v1/command-centre/status` and `/commands`): implemented in SHADOWCORE PR #14 (not yet merged). The WHITE HACKER adapter is aligned with that PR's source-aligned request/response contract and remains disabled by default (`SHADOWCORE_COMMAND_CENTRE_ENABLED`); it is not exposed in diagnostics until the PR merges and a staging host is verified.

## Connection portal

`Settings & integrations` (`/api/shadowcore/diagnostics`) runs read-only diagnostics on demand:

- configuration presence (names only, never values)
- HEART verification result, permissions and key match
- service status + timestamp
- learning storage state
- declared capabilities (`/capabilities`) and the modules SHADOWCORE marks unavailable
- requested-versus-granted owner permission coverage
- per-field configuration checks for every environment variable and portal value
- per-record revocation delivery status (`revocationRecords`) with attempt count and last error
- signature timing and total round trip
- probe history persisted in `fx1_shadowcore_probes`, with last verified and last non-verified probe

Every probe writes an audit record (`fx1_audit_events`) when the database is available. A probe never triggers inference.

## AI workstation behaviour

`/api/ai/chat` with `provider: "auto"` tries the signed BRAIN endpoint first. Precedence:

1. BRAIN `response` → returned with `backend: "shadowcore"`.
2. Explicit refusals (400/401/403/404/429/5xx except 503/504), uncorrelated response IDs, or malformed payloads → error returned; no silent fallback.
3. `not_configured` or `service_unavailable` (network, timeout, 503/504) → fallback to the WHITE HACKER provider router only if the request allows it. The response carries `backend: "white-hacker-provider"` and `shadowcoreState`, and the UI labels which backend answered.

Direct providers (`openai`, `anthropic`, `gemini`, `ollama`) never fall back silently, and the router only falls back to Ollama when the loopback endpoint is actually reachable.

## Local development

SHADOWCORE and WHITE HACKER both default to port 3000. Run Next.js on another port (for example `PORT=3001 pnpm dev`) and point `SHADOWCORE_ORIGIN` at the SHADOWCORE listener with the loopback development opt-in. Restrict the SHADOWCORE port on the development network.
