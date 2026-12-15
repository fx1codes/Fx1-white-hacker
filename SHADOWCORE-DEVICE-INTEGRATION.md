# WHITE HACKER device integration with SHADOWCORE

WHITE HACKER is a separately deployable client. It does not enroll devices or mint credentials. A SHADOWCORE administrator creates, approves, rotates, and revokes each device through SHADOWCORE's administrator-controlled device API/UI. Never send the one-time issued token to a browser or place it in repository files.

## Server configuration

Configure these values in the WHITE HACKER server's secret/environment facility, not in client-exposed `NEXT_PUBLIC_*` variables:

| Variable | Value |
|---|---|
| `SHADOWCORE_ORIGIN` | HTTPS origin of the SHADOWCORE service; loopback HTTP is allowed only for isolated local development. |
| `SHADOWCORE_SERVICE_KEY_ID` | Active SHADOWCORE service identity key ID. |
| `SHADOWCORE_SERVICE_PRIVATE_KEY` | Matching Ed25519 PKCS#8 private key, stored server-side only. |
| `FX1_ACCOUNT_ID` | Stable `fx1_<64 lowercase hex>` account explicitly authorized by the SHADOWCORE administrator. No email-derived identity fallback exists. |
| `FX1_DEVICE_ID` | Device UUID created by SHADOWCORE for this deployment. |
| `FX1_DEVICE_TOKEN` | One-time token issued by SHADOWCORE, retained only in server-side secret storage. |

Use a distinct enrolled identity for each independently controlled client deployment. Do not use an iPhone or Kali profile for the WHITE HACKER service. SHADOWCORE's current profile permissions are defined and enforced there; the WHITE HACKER service integration must be given only the device profile/permissions required for its actual calls. Enrollment does not grant Super Admin.

## Request security and contracts

The server signs the exact HTTP method, path, timestamp, random nonce, and SHA-256 hash of the exact transmitted body with the SHADOWCORE service's Ed25519 identity. Browser cookies and inbound authorization/signature headers are not forwarded. Account/device fields in client bodies are overwritten by server configuration. HTTPS is required outside loopback development. SHADOWCORE remains responsible for device token hashing, account binding, expiry, permission checks, replay rejection, and revocation.

WHITE HACKER calls the versioned `/api/integrations/white-hacker/v1` contracts implemented by SHADOWCORE: `auth/verify`, `status`, `learning/status`, `learning/read` (POST), `learning/records/lesson`, `learning/records/instruction`, `learning/observations`, `learning/feedback`, `learning/records/:recordId/review`, `learning/records/:recordId/delete`, and `brain/query`. There is no service-facing device registration/revocation call. Corrections use feedback/proposal semantics; approved corrections supersede prior knowledge according to SHADOWCORE state. Read only approved memory as SHADOWCORE permits. Request IDs for Brain calls are generated server-side and response correlation is validated.

HTTP 401/403 failures are surfaced without credential detail. A 401 can indicate invalid, expired, revoked, replayed, or rotated credentials; confirm the device in SHADOWCORE's administrator interface. Rotate or revoke credentials there, then update the WHITE HACKER server secret configuration and restart the service. An incomplete or invalid configuration fails closed. A configured SHADOWCORE Brain failure never falls back to standalone WHITE HACKER AI.

## Verification boundary

Repository tests use synthetic identities and a local synthetic service. They do not prove a live SHADOWCORE deployment, real device enrollment, staging database persistence, or provider connectivity. Perform end-to-end checks only against an approved isolated staging service after its service key, device enrollment, database role, schema, and provider have been verified. No migration is applied by WHITE HACKER.
