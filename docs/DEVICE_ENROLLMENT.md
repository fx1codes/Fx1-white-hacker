# Device enrollment contract

WHITE HACKER keeps an owner-scoped device registry in its own database. A device is never trusted because it was registered: pairing and authorisation are two separate steps, and every step is audited.

> For the five-device ecosystem matrix (Windows laptop, Kali/WSL2, iPhone, itel Android, Samsung UE37D6500), restricted command permissions and the owner-mediated SHADOWCORE authorization chain, see [`DEVICE_ECOSYSTEM.md`](DEVICE_ECOSYSTEM.md). Owner authorisation and revocation now also require fresh owner authorization (re-entering the owner password for a 5-minute purpose-bound grant).

## Supported device categories

| Platform | Device types |
| --- | --- |
| Windows | Windows 11, Windows 10, Windows desktop, Windows laptop |
| Linux | Kali Linux, Ubuntu, Debian, Fedora, other Linux distribution |
| Apple | iPhone, iPad, macOS (planned) |
| Android | Android smartphone, Android tablet |
| Other | Smart TV, local-network device, other supported device |

The device companion at `/companion` enrols **Android** (Platform `android`) and **iPhone / iPad** (Platform `apple`, device type `iPhone` or `iPad`). Windows, Linux and TV agents are not shipped.

## States

| State | Meaning |
| --- | --- |
| `awaiting_pairing` | Registered by the owner; a short-lived pairing code exists. |
| `paired` | The device proved possession of the pairing code and reported its runtime inspection. No permissions yet. |
| `authorized` | The owner granted a bounded permission profile: `monitor` (status reports only) or `standard` (status reports + approved diagnostics). |
| `revoked` | Permissions cleared immediately; pending codes invalidated. |

Online/offline is derived from `last_seen_at` (5-minute window). Without a companion sending heartbeats, a paired device reports offline once that window passes.

## Pairing flow

1. **Owner registers the device** in Device management. The server creates the device, a random `deviceKey` (UUID) and a pairing code (`XXXX-XXXX`, 8 characters from an unambiguous alphabet) that is valid for 10 minutes and 5 attempts. Only the SHA-256 hash of the code is stored; the code is shown once. The owner UI renders a QR code encoding only `https://<host>/companion?code=<pairing-code>&device=<device-key>`.
2. **Device enrols** through the public endpoint using the code as its credential:

```http
POST /api/devices/enroll
Content-Type: application/json

{
  "deviceKey": "<uuid issued at registration>",
  "pairingCode": "ABCD-2345",
  "publicKey": "<P-256 or Ed25519 public key, SPKI PEM>",
  "osVersion": "Android 13",
  "inspection": {
    "platform": "android | ios | other",
    "model": "itel A60s",
    "manufacturer": "itel",
    "osVersion": "Android 13",
    "browser": "Chrome 140",
    "userAgent": "…",
    "standalone": false,
    "secureContext": true,
    "storage": { "quotaMb": 2048, "usageMb": 12, "availableMb": 2036, "persisted": false },
    "memory": { "deviceMemoryGb": 4, "hardwareConcurrency": 8 },
    "display": { "widthPx": 720, "heightPx": 1600, "pixelRatio": 2, "colorDepth": 24, "touchPoints": 5 },
    "network": { "type": "wifi", "effectiveType": "4g", "downlinkMbps": 10.5, "rttMs": 50, "saveData": false, "online": true },
    "permissions": { "microphone": "prompt", "camera": "prompt", "notifications": "prompt", "geolocation": "prompt" },
    "apis": { "getUserMedia": true, "speechRecognition": true, "platformAuthenticator": true, "…": true },
    "devices": { "cameras": 2, "microphones": 1 },
    "platformAuthenticatorAvailable": true
  },
  "keyStorage": "platform_authenticator | webcrypto_nonextractable | unknown",
  "platformCredentialId": "<base64url WebAuthn credential id, required for platform_authenticator>"
}
```

Responses:

- `200 { enrolled: true, deviceId, status: "paired", pairedAt, deviceToken, tokenExpiresAt, platformFamily, platformVerified, keyStorage, inspectionReported }`
- `400` malformed request, invalid inspection/key storage, or **platform mismatch** (the inspection's OS family does not match the device type the owner registered — an iPhone cannot enrol against an Android record or vice versa)
- `401` invalid or expired code (the same answer is returned for unknown device keys)
- `409` device already paired
- `429` five failed attempts — the challenge is closed; the owner must issue a new code

`deviceToken` is the device-specific session credential (`whd_…`, 256 bits). It is generated on the server, returned **once** to the enrolling device over HTTPS, and only its SHA-256 hash is stored. It is never placed in a QR code, an audit event, a URL or a log line.

The inspection report is bounded and strictly validated in `lib/device-inspection.ts` (allowlisted API keys, bounded strings/numbers, fixed permission keys, max serialized size). Unknown keys or out-of-range values reject the request. If a report is present and its `platform` differs from the registered platform family, the enrollment is refused.

3. **Owner authorises** the paired device with a permission profile in Device management. The approval is stored with `authorization_source = 'owner_local'` and `heart_authorization = 'not_available'` and shown in the UI as *Local owner approval · HEART: not available*.
4. **Owner revokes** at any time. Revocation also consumes pending pairing challenges and queues a signed revocation event for SHADOWCORE HEART (`fx1_shadowcore_revocations`), retried until the SHADOWCORE revocation contract endpoint is deployed.

## Device keys and proof

- **Device identity key (always when supported):** on first enrollment the companion generates an ECDSA P-256 key pair with WebCrypto. The private half is re-imported as a **non-extractable** `CryptoKey` and stored in IndexedDB; the SPKI public key is registered at enrollment. From then on every heartbeat body must carry `X-Device-Signature` (base64url IEEE-P1363 ECDSA-SHA256) and `X-Device-Timestamp` (13-digit epoch ms). The signed message is `whd-heartbeat:v1\n<deviceKey>\n<timestamp>\n<sha256(raw body)>`. Missing, stale (5-minute skew), tampered or wrong-device signatures return `401`.
- **Hardware-backed key (where the platform exposes one):** if `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()` is true, the companion creates a WebAuthn platform credential (`authenticatorAttachment: "platform"`, attestation none) during enrollment. On Chrome for Android this credential is generated and held in the Android Keystore; on iOS Safari it is held by the Secure Enclave. WHITE HACKER stores only the SHA-256 hash of the credential id in `key_attestation` and reports `keyStorage = platform_authenticator` plus the `hardwareBackedKeys` capability. If the platform does not expose an authenticator (or the user cancels), the companion falls back to the non-extractable WebCrypto key and says so in the UI (`keyStorage = webcrypto_nonextractable`).
- **No overclaiming:** a web app cannot perform per-heartbeat WebAuthn assertions (they require user verification), so the platform credential is registered and labelled as enrolled, not as verified per request. Per-request proof is the device P-256 signature above.

## Device inspection

The companion inspects the **physical device at runtime** (no prompts, no assumptions) via `inspectDevice()` and sends the report at enrollment and on every heartbeat:

- platform, model, manufacturer, OS version, browser (User-Agent Client Hints where exposed, UA parsing otherwise)
- storage: `navigator.storage.estimate()` quota/usage/available plus `persisted()` — this is the **browser storage quota**, not total phone storage, and is labelled as such
- hardware: logical cores, `deviceMemory` where exposed, enumerated camera/microphone input counts, display metrics and touch points
- network: online state, connection type/effective type/downlink/RTT/saveData where the browser exposes it
- permissions: microphone, camera, notifications, geolocation current states
- supported APIs: getUserMedia, enumerateDevices, speech recognition, notifications, service worker, push manager, platform authenticator, Bluetooth, NFC, vibration, wake lock, share, IndexedDB, WebCrypto, screen orientation
- standalone/installed-app state and secure-context state

Reports are stored on `fx1_devices.inspection`, have their own history in `fx1_device_inspections`, and are surfaced in Device management and device diagnostics under **Device inspection report**. An inspection is accepted only when its OS family matches the registered device type; that sets `platform_verified_at` and shows as **Platform verified**.

## Honest limits

- **Windows / Kali / WSL2 agents are not shipped.** Their enrollment, signed-heartbeat and restricted probe contracts are ready: an owner-authorized `standard` agent device may only be queued one of the four allowlisted read-only probes (`os_identity`, `network_interfaces`, `disk_usage`, `uptime`). No shell, arguments, file transfer or arbitrary command exists.
- **Smart TV (Samsung UE37D6500) is capability-profile-only.** It cannot redeem a pairing code or run a companion; the standard profile and remote actions are refused server-side. Only the monitor profile is available and no TV control is implemented.
- **Website companion cannot run diagnostic probes.** The phone companion shows `diagnostic_probe` actions if one is ever queued to it and refuses to run them; probes belong to the desktop agent.
- SHADOWCORE does not expose per-device HEART authorisation to the signed service identity, and its service-side device registration endpoint always refuses. WHITE HACKER therefore does not claim HEART approved a personal device.
- The companion is a web app (installable PWA), not a native APK/IPA. It cannot call the Android Keystore or iOS Secure Enclave APIs directly; it reaches them only through the WebAuthn platform authenticator described above.
- Push notifications: the Notification API works in the foreground once granted. Background push needs a configured push service (VAPID/FCM/APNs) which is not configured, so `pushRegistration` is reported `false` and not claimed. On iPhone, web notifications require the companion added to the Home Screen on iOS 16.4+; the UI says so.
- Speech recognition uses the browser/OS speech service (Google on Android Chrome, Apple on iOS Safari); WHITE HACKER never receives the audio, but the audio does leave the phone to that provider. Only an explicitly sent transcript reaches WHITE HACKER.
- **Physical itel A60s (A662LM) verification is pending:** the agent sandbox has no USB/ADB connection to the phone. Actual Android version, storage quota, network, permission prompts, speech recognition, notification delivery and key-storage attestation will be recorded only when the owner opens the companion on that phone. Do not treat any report in Device management as physical-device verified until the inspection timestamp comes from the phone itself.

## Device companion (`/companion`) — Android and iPhone

The companion detects the platform from the device it runs on and adapts labels and guidance:

- **Android (Chrome):** "Android companion"; installable via Chrome's Install app prompt; speech recognition via Web Speech API; screen-lock/Keystore platform credential when available.
- **iPhone / iPad (Safari):** "iPhone companion"; add-to-Home-Screen guidance (required for notifications on iOS 16.4+); Face ID/Touch ID platform credential via Secure Enclave when available; Safari exposes less hardware/network data, which is shown as unavailable rather than guessed.

### Enrollment

1. The owner signs in, opens **Device management**, registers the phone — Android → Android smartphone/tablet, or Apple → iPhone/iPad — and receives a pairing code, device key and QR code.
2. Scanning the QR opens `/companion` pre-filled with `code` and `device`. The QR never contains the long-lived device credential.
3. The companion runs device inspection, prepares its P-256 device key, optionally registers a platform-authenticator credential, submits `POST /api/devices/enroll`, stores the returned credential encrypted in IndexedDB and strips the query string from the address bar.

### Device session

- **Credential:** `Authorization: Bearer <deviceToken>` plus `X-Device-Key: <uuid>`, and for keyed devices `X-Device-Signature` / `X-Device-Timestamp`. No owner cookie is accepted on device routes.
- **Expiry:** rolling 24-hour lifetime renewed by authenticated heartbeats, capped at 30 days from issue. Expired, revoked or logged-out credentials return `401`.
- **Heartbeat:** `POST /api/devices/heartbeat` (JSON) reports app version, OS version, network type, capabilities (`voiceInput`, `cameraInput`, `notifications`, `pushRegistration`, `hardwareBackedKeys`, `installedApp`) and the runtime inspection. It updates last-seen, heartbeat count, inspection and telemetry.
- **Logout / disconnect:** clears the credential, push registration and pending actions, sets the device back to `awaiting_pairing`, records `device_logout`.
- **Revocation:** owner revocation clears credentials and push data immediately, cancels pending actions and queues the SHADOWCORE revocation event.

### Owner-approved actions

`standard` profile devices that are owner-authorized can receive three bounded actions: `ping`, `notify` (≤200 printable characters) and `permission_report`. Each expires after 5 minutes, must be confirmed visibly on the device before it runs, and there is no remote shell, file access, screen capture or arbitrary control. Results and declines are audited.

### Input permissions

- **Voice (EAR):** explicit buttons; audio is processed by the browser speech service and never sent to WHITE HACKER; a transcript is sent only on tap (`POST /api/devices/voice`, authorized `standard` devices only).
- **Camera (EYES):** explicit `getUserMedia`, preview, capture/discard in page memory only; tracks stop on discard, turn off, logout or unmount.
- **Notifications (MOUTH):** explicit permission request; foreground test notifications only; honest push status.

### Diagnostics and audit

`GET /api/devices/[id]/diagnostics` (owner-only) returns connection state, session state, heartbeat count, last reported OS/capabilities, the latest inspection report plus history, recent actions and audit records. Audited events include `device_registered`, `pairing_code_issued`, `device_enrolled`, `device_inspection_reported`, `device_authorized`, `device_action_queued`, `device_action_executed`, `device_action_declined`, `device_voice_transcript`, `device_logout`, `device_renamed`, `device_revoked`.

### Verification status

- Backend flow verified end-to-end against the project database: owner registers Android device → iPhone inspection rejected as platform mismatch → Android enrols with inspection, P-256 key and platform credential → unsigned heartbeat rejected → signed heartbeat accepted with inspection stored → tampered body rejected → iOS inspection inside Android heartbeat rejected → owner authorizes → diagnostics show active session, platform verification and inspection history → iPhone registration + iOS enrollment + signed heartbeat accepted → revocation.
- Contract unit tests cover inspection validation, platform families, key storage, P-256/Ed25519 public keys and heartbeat signature verification.
- Companion UI verified in a browser at a mobile viewport (inspection panel, enrollment form, layout) — see verification notes in the change that introduced this document section.
- **Physical itel A60s and a physical iPhone have not been tested by the agent.** No device was attached to the build environment. Android version, OEM background behaviour, real permission prompts, speech recognition, notification delivery, Keystore/Secure Enclave credential creation and storage quota must be verified on the actual phones by opening the QR link.

## Data model (Neon Postgres, additive)

- `fx1_devices` — owner, name, platform, platform detail, OS version, device key, public key, state, permission profile, authorisation source, HEART status, timestamps; session columns (`device_token_hash`, `device_token_issued_at`, `device_token_expires_at`, `heartbeat_count`, `companion_version`, `capabilities`, `push_registered`, `push_token` never returned by any API, `last_heartbeat`); inspection and key columns (`inspection`, `inspection_reported_at`, `key_storage`, `key_attestation`, `platform_verified_at`).
- `fx1_device_pairing_challenges` — hashed code, expiry, attempts, consumption time.
- `fx1_device_actions` — owner-confirmed actions and outcomes.
- `fx1_device_inspections` — append-only history of runtime inspection reports (`source`: enrollment/heartbeat).
- `fx1_audit_events` — device lifecycle and action audit records.

All queries are parameterised and scoped by the owner email derived from the verified session cookie; enrollment is scoped by the device key and hashed pairing code.
