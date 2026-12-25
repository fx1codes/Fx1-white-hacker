# WHITE HACKER — owner/admin recognition and device ecosystem report

This report covers the work on branch `feat/shadowcore-key-activation-prep` on top of commit `b7021b3`. It preserves the prior SHADOWCORE activation preparation and adds owner identity recognition, fresh authorization for sensitive operations, ecosystem readiness for the five target devices, an owner-mediated SHADOWCORE device authorization chain, and the **Owner & device control** dashboard area.

Nothing was deployed, no production environment variable was changed, no private key or credential was printed or committed, and no remote device execution or unrestricted device control was enabled.

## A. Owner and admin recognition — implemented

| Requirement | Implementation |
| --- | --- |
| Recognise the authenticated account owner as primary administrator | `lib/owner-identity.ts` — `recognizeOwner()` derives `principalKind: owner`, `role: owner`, `administrator: true`, `primaryAdministrator: true` from the server-verified session snapshot plus the configured owner email. |
| Persistent, secure owner identity | Config-based owner identity (`FX1_ADMIN_EMAIL` with no default) plus persistent `fx1_owner_sessions` records; identity is surfaced with a persistent FX1 account ID (`FX1_ACCOUNT_ID` or derived `fx1_<64 hex>`). |
| Distinguish owner from ordinary users, guests and enrolled devices | Five principal kinds (`owner`, `administrator`, `user`, `guest`, `device`) with explicit `ownerAccess` /`administrator` flags in `PRINCIPAL_CLASSIFICATIONS`; `describeDevicePrincipal()` proves a device never gets owner/admin access. Only the owner has owner access in this deployment; there are no ordinary user accounts; guests are unauthenticated. |
| Secure owner sessions across authorised devices | Existing HMAC-signed session + rolling year expiry + remembered-device (30-day rotating, single-use, hashed) mechanism, now displayed with recognition state in the dashboard. |
| Display recognised owner and authorization state in the dashboard | New **Owner & device control** area and an **Overview dashboard** card driven by `/api/owner/control` and `/api/overview`; `/api/admin/session` now returns `identityKind: "owner"`, `primaryAdministrator: true`, `administrator: true`, `sessionReference`. |
| Require fresh authorization for sensitive operations | `lib/owner-fresh-auth.ts` + `POST /api/admin/reauth`: re-enter the owner password for one named purpose; a 5-minute HMAC grant bound to the verified session reference and exact purpose. Enforced on device authorize/revoke, device action queueing, device capability requests and session/remembered-device revocations. `X-FX1-Reauth-Required` is returned on 403. UI step-up dialog in Administration, Device management and Owner & device control. |
| Session revocation and device revocation | Existing session, remembered-device and device revocation flows, now behind fresh authorization; revocations still queue durably for SHADOWCORE. |
| Auditable owner activity history | Existing `fx1_owner_auth_events` + `fx1_audit_events`, extended with `owner_reauth` success/rejected/rate_limited and `owner_authorization_denied` events; shown in the control area. |
| Prevent unauthorised users claiming administrator status | Recognition fails closed (`not_owner`, `not_authenticated`, `session_expired`, `unconfigured`); no client-supplied email, role flag or header is accepted as proof; `requireOwner` runs on every route. |
| Do not rely on email address alone | Proof chain: configured owner email + scrypt password at sign-in + HMAC-signed session cookie + active server session record. Recognising an email without a verified session never grants privileges. |
| WHITE HACKER remains the sole human owner/admin entry point | No SHADOWCORE admin login was added; the control area is inside the WHITE HACKER workstation and every API is owner-scoped. |

## B/C. Five-device ecosystem readiness

Code: `lib/device-ecosystem.ts`, `lib/device-agent-policy.ts`, `lib/device-contract.ts` (`diagnostic_probe`, `Kali Linux (WSL2)`), `lib/workstation-store.ts` (server-side profile and probe enforcement), `docs/DEVICE_ECOSYSTEM.md` (full matrix).

| Device | Registration + unique identity | Owner approval | Device auth | Capability discovery | Status / last seen | Permissions | Revocation / re-enrolment | Health diagnostics + audit | External dependency |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Windows laptop | Contract ready: device key + P-256 key via enroll | Yes (fresh auth) | Signed heartbeats (contract) | Agent-reported heartbeat + allowlisted probes | Heartbeat window; never claimed online without a heartbeat | monitor / standard; `agent:diagnostic` probes | Existing revoke + new pairing code | Existing diagnostics route + audit | Companion agent to be built and run on the laptop |
| Kali Linux / WSL2 | Contract ready; new `Kali Linux (WSL2)` device type | Yes | Signed heartbeats (contract) | Agent heartbeat + restricted read-only probes | Same | monitor / standard; restricted command allowlist enforced server-side | Same | Same | Linux agent to be built and run in Kali/WSL2 |
| iPhone | Implemented: `/companion` PWA, P-256 + Secure Enclave platform credential | Yes | Signed heartbeats | Runtime inspection | Same | monitor / standard | Implemented | Implemented | Physical iPhone to complete enrollment |
| itel Android | Implemented: `/companion` PWA, P-256 + Keystore platform credential | Yes | Signed heartbeats | Runtime inspection | Same | monitor / standard | Implemented | Implemented | Physical itel phone to complete enrollment |
| Samsung UE37D6500 | Registered as Smart TV only; no device-side proof, so it cannot reach paired/authorized | Required, unavailable until an interface is verified | None | Research profile only | Never reported online | monitor only — standard refused server-side | Owner revoke queue | Viewable in control area | Physical TV + decision before any interface |

Honest limits:

- The Windows and Linux companion agents are **not shipped**; their enrollment, signed-heartbeat and restricted-probe contracts are ready and tested.
- Physical iPhone and itel Android verification remains pending until the owner opens the companion on each phone.
- The Samsung UE37D6500 is a 2011 D-series TV: SmartThings and the Tizen WebSocket remote API are not available; the legacy TCP 55000 remote protocol is a research candidate only and is not enabled or verified. No TV control exists in WHITE HACKER.

## D. SHADOWCORE integration

Existing owner-session assertion + HEART gate preserved. Added `POST /api/devices/:id/capabilities` (`lib/shadowcore-device-chain.ts`) implementing:

`WHITE HACKER owner authentication → fresh owner authorization → signed service request + owner assertion → SHADOWCORE HEART verification → device/account permission verification → BRAIN / MIND operation → authorization recheck → audit`

- Capabilities: `brain:query` (scope `brain:query`) and `learning:read` (scope `learning:read`), only for owner-authorized `standard` companion/agent devices.
- Recheck discards the result if the session or device authorization changes during the operation (`409`, `recheck_failed`, result withheld).
- Audit records contain no prompts, tokens, account IDs or secrets.
- SHADOWCORE-side HEART assertion consumption and the revocation endpoint remain pending in the separate SHADOWCORE repository (`docs/OWNER_SESSION_HEART_CONTRACT.md`). Integration is **not** reported active until a real signed request is verified by SHADOWCORE HEART.

## E. Dashboard

- **Owner & device control** (`components/owner-device-control.tsx`, nav item under Overview, `GET /api/owner/control`): recognised owner + primary administrator status + authorization state, identity proof chain, session/account identity, last successful authentication, last fresh authorization, identity-separation table (owner/user/guest/device), fresh-authorization policy, five-target ecosystem readiness matrix with expandable enrollment/capability/limit details and TV research, pending enrollment approvals, enrolled devices with permissions/connection/heartbeats/revocation controls (step-up protected), owner-mediated SHADOWCORE capability request with seven-step chain result, SHADOWCORE connection health + revocation queue, owner activity + audit history.
- **Overview dashboard**: recognised owner card, authorization state and ecosystem summary.
- **Administration / Device management**: step-up authorization dialog on sensitive actions; Smart TV monitor-only behavior; restricted probe control for Windows/Linux agents.
- **Companion**: shows `diagnostic_probe` actions honestly and refuses to run them in the browser (they belong to the desktop agent).

## F. Security validation and test evidence

New test files:

- `tests/owner-recognition.test.ts` — owner recognition, email-only rejection, expired/unconfigured states, principal separation, device principal never admin.
- `tests/owner-fresh-auth.test.ts` — grant TTL/purpose/session binding, tampering/expiry/wrong secret, reauth password flow and throttle path, missing/wrong-purpose grants on device authorize and session revocations, valid grants accepted, revoked session cannot reuse a grant.
- `tests/device-agent-policy.test.ts` — probe allowlist, injection/argument rejection, platform/profile rules, Smart TV standard-profile refusal, action validation.
- `tests/device-ecosystem.test.ts` — five targets, platform variants validity, Samsung research honesty, readiness never invents IDs/connections, Kali WSL2 variant.
- `tests/shadowcore-device-chain.test.ts` — capability→scope mapping, cross-account/revoked/under-permissioned/TV denials, post-operation session recheck, route rejection for anonymous/cross-origin, input validation before registry/SHADOWCORE access, owner control + overview owner recognition without fabricated devices.
- `tests/admin-origin-policy.test.ts` updated: session revocation now asserts the step-up requirement and supplies a matching grant.

Coverage of the requested scenarios: unauthorised owner claims (email/role mismatch, unconfigured), device impersonation (session/device separation, device principal, existing signed-heartbeat tests), expired credentials (grant TTL, session expiry, revoked session), revoked devices (authorization evaluation), cross-account access (owner mismatch), session expiration (recheck), authorization failures (fresh grant missing/wrong purpose, HEART failure paths already covered in owner-session contract tests).

Validation commands run: `pnpm lint`, `pnpm exec tsc --noEmit`, `pnpm test` (267 tests, 0 failures), `pnpm build` (see final chat report for the exact outcome).

## Files changed

Added:

- `lib/owner-identity.ts`, `lib/owner-fresh-auth.ts`, `lib/owner-fresh-auth-shared.ts`
- `lib/device-agent-policy.ts`, `lib/device-ecosystem.ts`, `lib/shadowcore-device-chain.ts`
- `app/api/admin/reauth/route.ts`, `app/api/owner/control/route.ts`, `app/api/devices/[id]/capabilities/route.ts`
- `components/fresh-authorization.tsx`, `components/owner-device-control.tsx`
- `docs/DEVICE_ECOSYSTEM.md`, `docs/OWNER_DEVICE_ECOSYSTEM_REPORT.md`
- `tests/owner-recognition.test.ts`, `tests/owner-fresh-auth.test.ts`, `tests/device-agent-policy.test.ts`, `tests/device-ecosystem.test.ts`, `tests/shadowcore-device-chain.test.ts`

Modified:

- `lib/api-helpers.ts`, `lib/device-contract.ts`, `lib/schema.ts`, `lib/workstation-store.ts`
- `app/api/admin/session/route.ts`, `app/api/admin/sessions/route.ts`, `app/api/devices/[id]/route.ts`, `app/api/devices/[id]/actions/route.ts`, `app/api/devices/heartbeat/route.ts`, `app/api/overview/route.ts`
- `components/administration.tsx`, `components/device-management.tsx`, `components/device-companion.tsx`, `components/overview-dashboard.tsx`, `components/workstation.tsx`
- `tests/admin-origin-policy.test.ts`, `docs/FEATURE_INVENTORY.md`, `docs/DEVICE_ENROLLMENT.md`, `README.md`

## Remaining external dependencies

1. Windows companion agent and Kali/WSL2 Linux companion agent (not built here).
2. Physical iPhone, itel Android phone and Samsung UE37D6500 for real enrollment/inspection verification.
3. SHADOWCORE repository work: HEART owner-assertion enforcement, owner grants, revocation endpoint (documented contract).
4. No deployment, production env change, key registration or paid AI activation was performed.

## Next activation steps

1. Set real `SHADOWCORE_ORIGIN`, `SHADOWCORE_SERVICE_KEY_ID`, `SHADOWCORE_SERVICE_PRIVATE_KEY`, `FX1_DEVICE_ID`, `FX1_DEVICE_TOKEN` on the intended environment and run the connection probe.
2. Have the SHADOWCORE owner provision the public key and enroll this deployment as an FX1 device through SHADOWCORE's own approval process.
3. Deploy the SHADOWCORE HEART assertion enforcement and revocation endpoint, then confirm a signed device capability request and a queued revocation are accepted (real signature verification only).
4. Register the Windows laptop, Kali/WSL2, iPhone and itel Android in Device management; enroll the phones via `/companion` and authorize them with fresh owner authorization; build the desktop agents against the documented contract.
5. Register the Samsung TV as a Smart TV record only; verify interfaces on the physical unit before enabling anything beyond the capability profile.
