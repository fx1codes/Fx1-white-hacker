# Device enrollment contract

WHITE HACKER keeps an owner-scoped device registry in its own database. A device is never trusted because it was registered: pairing and authorisation are two separate steps, and every step is audited.

## Supported device categories

| Platform | Device types |
| --- | --- |
| Windows | Windows 11, Windows 10, Windows desktop, Windows laptop |
| Linux | Kali Linux, Ubuntu, Debian, Fedora, other Linux distribution |
| Apple | iPhone, iPad, macOS (planned) |
| Android | Android smartphone, Android tablet |
| Other | Smart TV, local-network device, other supported device |

## States

| State | Meaning |
| --- | --- |
| `awaiting_pairing` | Registered by the owner; a short-lived pairing code exists. |
| `paired` | The device proved possession of the pairing code (and optionally supplied an Ed25519 public key). No permissions yet. |
| `authorized` | The owner granted a bounded permission profile: `monitor` (status reports only) or `standard` (status reports + approved diagnostics). |
| `revoked` | Permissions cleared immediately; pending codes invalidated. |

Online/offline is derived from `last_seen_at` (5-minute window). Without a companion agent sending heartbeats, a paired device reports offline once that window passes.

## Pairing flow

1. **Owner registers the device** in Device management. The server creates the device, a random `deviceKey` (UUID) and a pairing code (`XXXX-XXXX`, 8 characters from an unambiguous alphabet) that is valid for 10 minutes and 5 attempts. Only the SHA-256 hash of the code is stored; the code is shown once.
2. **Device enrolls** through the public endpoint using the code as its credential:

```http
POST /api/devices/enroll
Content-Type: application/json

{
  "deviceKey": "<uuid issued at registration>",
  "pairingCode": "ABCD-2345",
  "publicKey": "<optional Ed25519 public key, SPKI PEM>",
  "osVersion": "<optional reported version>"
}
```

Responses:

- `200 { enrolled: true, deviceId, status: "paired", pairedAt, deviceToken, tokenExpiresAt }`
- `400` malformed request
- `401` invalid or expired code (the same answer is returned for unknown device keys)
- `409` device already paired
- `429` five failed attempts — the challenge is closed; the owner must issue a new code

`deviceToken` is the device-specific session credential. It is generated on the server, returned **once** to the enrolling device over HTTPS, and only its SHA-256 hash is stored. It is never placed in a QR code, an audit event, a URL or a log line.

Each attempt increments the challenge counter before the code is compared, so brute force is bounded by the attempt cap and the expiry, both enforced in the database.

3. **Owner authorises** the paired device with a permission profile in Device management. The approval is stored with `authorization_source = 'owner_local'` and `heart_authorization = 'not_available'` and shown in the UI as *Local owner approval · HEART: not available*.
4. **Owner revokes** at any time. Revocation also consumes pending pairing challenges and queues a signed revocation event for SHADOWCORE HEART (`fx1_shadowcore_revocations`), retried until the SHADOWCORE revocation contract endpoint is deployed.

## Honest limits

- SHADOWCORE does not expose per-device HEART authorisation to the signed service identity, and its service-side device registration endpoint always refuses (`403: Device enrollment requires independent account approval`). WHITE HACKER therefore does not claim HEART approved a personal device.
- Companion agents for Windows, Linux, iOS and smart TVs are not shipped. The enrollment endpoint above is the documented contract a future agent will use.
- The Android companion is a web app (`/companion`), not a native APK. It cannot use Android Keystore; the device credential is encrypted with a non-extractable AES-GCM key held in the browser's IndexedDB. Hardware-backed storage needs a native wrapper.
- Push notifications: the Notification API works in the foreground when Android Chrome grants permission. Background push (FCM) is not configured and is not claimed as available (`pushRegistration` is always reported `false` by the web companion).
- Permission profiles describe the declared scope of a companion; they are not enforced remotely today beyond which endpoints accept the device credential.
- Remote attestation of a device private key is future work.

## Android companion (`/companion`)

The owner-facing device is built as a permission-controlled Android companion web app. It treats the phone as a separately enrolled device — it never receives owner privileges.

### Enrollment

1. The owner signs in, opens **Device management**, registers the phone (platform Android → Android smartphone/tablet) and receives a pairing code, device key and a QR code.
2. The QR encodes only `https://<host>/companion?code=<pairing-code>&device=<device-key>`: a 10-minute, single-use, 5-attempt pairing code and the public device key. Scanning it with the Android camera opens the companion pre-filled. It never contains the long-lived device credential.
3. The companion submits `POST /api/devices/enroll`. On success the server issues a random `deviceToken` (`whd_…`, 256 bits), stores only its SHA-256 hash, and returns it once over HTTPS. The companion stores it encrypted in IndexedDB and strips the query string from the address bar.

### Device session

- **Credential:** `Authorization: Bearer <deviceToken>` plus `X-Device-Key: <uuid>`. No owner cookie is accepted on device routes.
- **Expiry:** rolling 24-hour lifetime renewed by authenticated heartbeats, capped at 30 days from issue. Expired, revoked or logged-out credentials return `401`.
- **Heartbeat:** `POST /api/devices/heartbeat` (JSON) reports app version, OS version, network type and capabilities (`voiceInput`, `cameraInput`, `notifications`, `pushRegistration`). It updates last-seen, heartbeat count and the telemetry shown in Device management. A paired-but-unauthorized device receives no actions.
- **Logout / disconnect:** `POST /api/devices/session/logout` clears the credential, push registration and pending actions, sets the device back to `awaiting_pairing`, and records `device_logout`. Reconnecting requires a new owner-issued pairing code and a new owner authorization.
- **Revocation:** owner revocation clears credentials and push data immediately, cancels pending actions and queues the SHADOWCORE revocation event as before.

### Owner-approved actions

`standard` profile devices that are owner-authorized can receive three bounded actions via `POST /api/devices/[id]/actions`:

| Action | Effect on the device |
| --- | --- |
| `ping` | Returns an acknowledgement; used as a connectivity check. |
| `notify` | Shows an Android notification with an owner-written message (max 200 printable characters). |
| `permission_report` | Reports microphone, camera and notification permission states. |

Rules enforced server-side:

- The owner must be authenticated (owner session cookie) and pass `confirmed: true`; the browser shows an explicit confirmation prompt first.
- Queuing requires `status = authorized` and `permission_profile = standard`.
- Actions expire after 5 minutes and appear on the next heartbeat.
- The device holder must confirm visibly in the companion before the action runs: the card shows the action and message with **Confirm on this device** / **Decline**, then the companion calls `POST /api/devices/actions`. Declined and expired actions never execute.
- Only these three action types exist. There is no remote shell, file access, screen capture or arbitrary control.

### Input permissions

- **Voice (EAR):** `Enable microphone` and `Start voice input` are explicit buttons. On Android Chrome the companion uses the Web Speech API for speech-to-text; audio never leaves the phone. A transcript is shown locally and is only sent when the person taps **Send transcript to WHITE HACKER** (`POST /api/devices/voice`), which requires an authorized `standard` device and records the text in the device audit history.
- **Camera (EYES):** `Enable camera` explicitly calls `getUserMedia` and shows a live preview; capture and discard are explicit. Frames stay in page memory and are never uploaded. Tracks stop on Discard, Turn camera off, logout, or page unmount. The app-wide `Permissions-Policy` allows camera only for same origin.
- **Notifications (MOUTH):** `Enable notifications` requests the Android browser notification permission only on tap; `Send test notification` requires granted permission. No notification is sent automatically.

### Diagnostics and audit

`GET /api/devices/[id]/diagnostics` (owner-only) returns the connection state, session credential state, heartbeat count, last reported OS/capabilities, recent actions and the device audit history. The Device management UI renders this in an owner-scoped diagnostics panel. Audited events: `device_registered`, `pairing_code_issued`, `device_enrolled`, `device_authorized`, `device_action_queued`, `device_action_executed`, `device_action_declined`, `device_voice_transcript`, `device_logout`, `device_renamed`, `device_revoked`.

### Verification status

- Backend flow verified end-to-end against the project database (enroll → paired heartbeat → owner authorize → owner-confirmed action → device-confirmed execution → voice transcript → diagnostics → logout → 401).
- Companion UI verified in headless Chromium at a 390×844 viewport: QR/prefill link, enrollment, encrypted credential storage, heartbeat, authorization state, pending-action confirmation, and logout.
- **Physical itel phone test has not been performed.** Android version, OEM battery/background behavior, real microphone/camera prompts, speech recognition and notification delivery must be verified on the actual itel device before Android integration is called complete.

## Data model (Neon Postgres, additive)

- `fx1_devices` — owner, name, platform, platform detail, OS version, device key, public key, state, permission profile, authorisation source, HEART status, timestamps. Added for companion sessions: `device_token_hash`, `device_token_issued_at`, `device_token_expires_at`, `heartbeat_count`, `companion_version`, `capabilities`, `push_registered`, `push_token` (never returned by any API), `last_heartbeat`.
- `fx1_device_pairing_challenges` — hashed code, expiry, attempts, consumption time.
- `fx1_device_actions` — owner-confirmed actions (`action_type`, `message`, `status`, `expires_at`, `delivered_at`, `responded_at`, `result`), scoped to a device and owner.
- `fx1_audit_events` — `device_registered`, `pairing_code_issued`, `device_enrolled`, `device_authorized`, `device_action_queued`, `device_action_executed`, `device_action_declined`, `device_voice_transcript`, `device_logout`, `device_renamed`, `device_revoked`.

All queries are parameterised and scoped by the owner email derived from the verified session cookie; enrollment is scoped by the device key and hashed pairing code.
