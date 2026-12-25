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

## Revocation delivery

Revocations are written locally first (`fx1_shadowcore_revocations`), deduplicated by idempotency key, and delivered only to the documented SHADOWCORE owner-session revocation endpoint. A record becomes `delivered` only after a 2xx confirmation; transient failures and `404` (endpoint not deployed) keep it `pending` and retryable; `401` stays pending so a key rotation does not strand it. SHADOWCORE `5be026f` does not expose that endpoint, so owner-session and remembered-device records remain queued. `/learning/devices/revoke` targets devices enrolled in the SHADOWCORE FX1 account and is not used for WHITE HACKER local devices.

## Local Python engine

The engine (`python -m engine`) binds to `127.0.0.1:8765` and is optional — nothing in the SHADOWCORE channel depends on it. `/api/engine/status` performs the bearer-authenticated health check against `FX1_ENGINE_URL` (default `http://127.0.0.1:8765`, HTTPS for an external runtime) using `FX1_LOCAL_API_TOKEN`, both of which may also be stored in the encrypted portal store. Failures return a diagnosis code instead of a bare "unavailable":

| Code | Meaning |
| --- | --- |
| `engine_token_missing` | `FX1_LOCAL_API_TOKEN` is not configured. |
| `engine_token_invalid` | The token is a placeholder or fails the format check. |
| `engine_url_invalid` | `FX1_ENGINE_URL` is not an HTTPS origin or loopback HTTP origin. |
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
| POST | `/api/integrations/white-hacker/v1/learning/records/:recordId/review` | `learning:review` | Approve or reject a proposed record. |
| POST | `/api/integrations/white-hacker/v1/learning/devices/revoke` | `devices:manage` | Revoke an FX1 device. |
| POST | `/api/integrations/white-hacker/v1/learning/devices/register` | `devices:manage` | **Not usable by services.** SHADOWCORE answers 403: device enrollment requires independent account approval. |

## Not exposed to the signed service channel

- Per-organ health (`GET /api/health`) is operator-session only, so WHITE HACKER does not display HEART/BRAIN/MIND/EYES/EARS/MOUTH/SENTINEL subsystem health.
- Provider lists, readiness and spending limits inside SHADOWCORE.
- SENTINEL alerts and telemetry: no signed endpoint exists yet; the SENTINEL workspace reports "feed not connected" and only lists local security signals.
- Per-device HEART authorisation for personal devices: approvals are recorded as local owner decisions and labelled `HEART: not available`.
- SHADOWCORE-side owner assertion enforcement and the revocation endpoint: WHITE HACKER issues `FX1-OWNER-SESSION-V1` assertions on privileged calls and queues revocations, but the current SHADOWCORE branch (`feature/shared-ai-engine-white-hacker`, `5be026f`) does not consume the assertion or expose `POST /api/integrations/white-hacker/v1/owner/session/revocations` yet. The portal marks the revocation capability as not exposed and reports queue status.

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
