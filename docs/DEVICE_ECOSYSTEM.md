# WHITE HACKER device ecosystem

WHITE HACKER is the sole human-facing owner/admin entry point. Every device is a separate identity: it authenticates with its own device key, bearer credential and signed heartbeats, requires explicit owner approval before it receives any permission, and never gains owner or administrator rights.

The same contract is encoded in code (`lib/device-ecosystem.ts`, `lib/device-agent-policy.ts`) and rendered in **Owner & device control** (`/api/owner/control`) and **Device management** (`/api/devices`). Readiness is derived only from real registered records — a target with no record is `not_registered` with no device ID and an `unknown` connection.

## Readiness matrix

| Target | Platform / type | Enrollment method | Identity proof | Owner approval | Capabilities (after approval) | Permission scopes | Revocation | Status reporting | Preparation state | External dependency |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Windows laptop | `windows` · Windows 11 / 10 / laptop | Companion **agent** (`POST /api/devices/enroll` with one-time code) | Pairing code + device P-256/Ed25519 key; signed `whd-heartbeat:v1` on every report | Required (paired → authorized) | Signed status reports, agent-reported inspection, allowlisted read-only probes | `device:status`, `device:diagnostics`, `agent:diagnostic` | Owner revoke clears credential hash, cancels pending actions, queues SHADOWCORE revocation | Online only after a signed heartbeat within 5 minutes; otherwise offline | **Agent contract ready** — agent not shipped | Windows laptop running the companion agent |
| Kali Linux / WSL2 | `linux` · Kali Linux / Kali Linux (WSL2) | Companion **agent** (`POST /api/devices/enroll`) | Pairing code + device P-256/Ed25519 key generated in the Linux environment; signed heartbeats | Required | Signed status reports, **restricted command permission scope** limited to the four allowlisted probes | `device:status`, `device:diagnostics`, `agent:diagnostic` | Same as Windows; probes take no arguments and are rejected server-side if not allowlisted | Signed heartbeat within 5 minutes | **Agent contract ready** — agent not shipped | Kali Linux or WSL2 host running the agent |
| iPhone | `apple` · iPhone | Web companion `/companion` (QR + one-time code) | Pairing code + non-extractable P-256 WebCrypto key; optional WebAuthn platform credential (Secure Enclave); signed heartbeats | Required | Signed status reports, runtime inspection, foreground notifications, explicit-tap voice transcript | `device:status`, `device:diagnostics`, `device:voice` | Owner revoke clears credential/push data, cancels pending actions, queues SHADOWCORE revocation | Signed heartbeat within 5 minutes | **Companion ready** (`webcrypto_nonextractable` / `platform_authenticator`) | Physical iPhone to complete enrollment and verify reported capabilities |
| itel Android phone | `android` · Android smartphone | Web companion `/companion` (QR + one-time code) | Pairing code + non-extractable P-256 WebCrypto key; optional WebAuthn platform credential (Android Keystore); signed heartbeats | Required | Signed status reports, runtime inspection, notifications/speech via browser, explicit-tap voice transcript | `device:status`, `device:diagnostics`, `device:voice` | Same as iPhone | Signed heartbeat within 5 minutes | **Companion ready** | Physical itel phone (e.g. A60s / A662LM) to complete enrollment and verify reported capabilities |
| Samsung UE37D6500 Smart TV | `other` · Smart TV | **None available** — the TV cannot run the companion or agent | **None implemented.** No device-side proof of possession exists, so the record stays `awaiting_pairing` | Required, but enrollment cannot complete until a supported interface is verified on the physical unit | Native AllShare/DLNA playback and Smart Hub only (not controlled by WHITE HACKER) | `device:status` (monitor profile only) | Owner revoke clears the record and queues any revocation; no credential exists | Never reported online; shown offline/unknown without a real report | **Capability profile only** | Physical TV on the local network + a deliberate decision before any control interface |

Profile rules enforced server-side (`lib/device-agent-policy.ts`):

- `monitor` = status reports only.
- `standard` = status reports + approved diagnostics (+ allowlisted probes on Windows/Linux). Smart TV and other companion-less records are refused the standard profile with `remote_actions_unsupported`.
- Device authorization is a separate owner action and now requires **fresh owner authorization** (re-enter the owner password; 5-minute grant bound to the session and purpose).

## Restricted command permissions (Windows / Kali / WSL2)

Scope `agent:diagnostic`, only for owner-authorized `standard` devices on `windows` or `linux`:

| Probe id | Read-only output |
| --- | --- |
| `os_identity` | OS name, version and architecture |
| `network_interfaces` | Interface names, addresses and link state |
| `disk_usage` | Filesystem mount points and free space |
| `uptime` | System uptime and boot time |

Requests carry a probe id and nothing else. Any other probe id, argument list or free-form command (`shell`, `os_identity --all`, `uptime; rm -rf /`, …) is rejected in validation and again when the action is queued. There is no shell, no file transfer, no screen capture, no remote input and no unattended elevation. Under WSL2 the agent uses outbound HTTPS polling, so no inbound listener or port forward is needed.

The device nonce/confirmation model is unchanged: every owner-queued action expires after 5 minutes and the device holder must confirm or decline it visibly.

## Samsung UE37D6500 Smart TV — research findings

Researched 2026-12-25 against public product/support information:

- **Hardware:** 2011 37-inch D-series LED Smart TV (1080p, 100 Hz), Smart Hub, Ethernet and Wi-Fi, AllShare/DLNA playback.
- **SmartThings:** not supported on 2011 D-series hardware; public compatibility guidance limits SmartThings / Smart View SDK support to later generations.
- **Tizen WebSocket remote-control API (wss://:8002):** not available on this generation.
- **Legacy network remote protocol (TCP 55000):** community bindings for this generation use HTTP-like requests with an on-screen **Allow** prompt on the TV. This is a research candidate only — **not enabled**, **not verified on the physical TV**, and any future integration would start read-only (capability reporting) and must never enable unrestricted control.
- **WHITE HACKER consequence:** the TV is a `capability_profile_only` target. It can be registered as a Smart TV record and reviewed; it cannot redeem a pairing code, receives no remote actions, cannot get the `standard` profile, and no TV control is implemented.

The structured research record (summary, supporting references, `verifiedOnPhysicalDevice: false`, `enabledInWhiteHacker: false`) is shown in the TV card under **Owner & device control → Device ecosystem readiness**.

## Device authorization through SHADOWCORE

`POST /api/devices/:id/capabilities` implements the owner-mediated chain (`lib/shadowcore-device-chain.ts`):

1. **WHITE HACKER owner authentication** — verified owner session, recognised as primary administrator.
2. Pre-flight local device permission check (ownership, authorized status, profile, not revoked).
3. **Fresh owner authorization** (`device:capability_request`).
4. **Signed service request + owner assertion** — `FX1-SERVICE-REQUEST-V1` with a nonce-bound `FX1-OWNER-SESSION-V1` assertion, after HEART confirms the service identity and scope.
5. **SHADOWCORE HEART verification** via `GET /api/integrations/white-hacker/v1/auth/verify`.
6. **Device/account permission verification** repeated after HEART answers — a revocation that landed while HEART was answering is honoured.
7. **BRAIN / MIND operation** — `brain/query` or `learning/read` using the deployment device credential and the owner-session assertion.
8. **Authorization recheck** — the owner session and device record are re-read; if either changed during the operation the result is discarded (`409 recheck_failed`).
9. **Audit** — decision and chain steps are recorded in `fx1_audit_events` without prompts, tokens or secrets.

Supported capabilities: `brain:query` (owner scope `brain:query`) and `learning:read` (owner scope `learning:read`). Only devices with the `standard` profile on a companion/agent platform can reach the chain. SHADOWCORE-side consumption of owner assertions and the revocation endpoint remain pending in the separate SHADOWCORE repository — WHITE HACKER never reports the integration as active until a real signed request is verified by HEART.

## Related documents

- [`OWNER_DEVICE_ECOSYSTEM_REPORT.md`](OWNER_DEVICE_ECOSYSTEM_REPORT.md) — implementation, test evidence and remaining dependencies
- [`DEVICE_ENROLLMENT.md`](DEVICE_ENROLLMENT.md) — pairing, enrollment and companion contract
- [`OWNER_SESSION_HEART_CONTRACT.md`](OWNER_SESSION_HEART_CONTRACT.md) — owner assertion and revocation contract
