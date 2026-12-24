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

- `200 { enrolled: true, deviceId, status: "paired", pairedAt }`
- `400` malformed request
- `401` invalid or expired code (the same answer is returned for unknown device keys)
- `409` device already paired
- `429` five failed attempts — the challenge is closed; the owner must issue a new code

Each attempt increments the challenge counter before the code is compared, so brute force is bounded by the attempt cap and the expiry, both enforced in the database.

3. **Owner authorises** the paired device with a permission profile in Device management. The approval is stored with `authorization_source = 'owner_local'` and `heart_authorization = 'not_available'` and shown in the UI as *Local owner approval · HEART: not available*.
4. **Owner revokes** at any time. Revocation also consumes pending pairing challenges and queues a signed revocation event for SHADOWCORE HEART (`fx1_shadowcore_revocations`), retried until the SHADOWCORE revocation contract endpoint is deployed.

## Honest limits

- SHADOWCORE does not expose per-device HEART authorisation to the signed service identity, and its service-side device registration endpoint always refuses (`403: Device enrollment requires independent account approval`). WHITE HACKER therefore does not claim HEART approved a personal device.
- No companion agent for Windows, Linux, Apple or Android ships in this repository. Until one exists: no heartbeats, no remote shell, no screen capture, no microphone or camera access, no arbitrary device control. The enrollment endpoint above is the documented contract a future agent will use.
- Permission profiles describe the declared scope of an agent; they are not enforced remotely today.
- Cryptography today covers the pairing code, transport, and optional Ed25519 public key parsing. Remote attestation of the device private key is future work.

## Data model (Neon Postgres, additive)

- `fx1_devices` — owner, name, platform, platform detail, OS version, device key, public key, state, permission profile, authorisation source, HEART status, timestamps.
- `fx1_device_pairing_challenges` — hashed code, expiry, attempts, consumption time.
- `fx1_audit_events` — `device_registered`, `pairing_code_issued`, `device_enrolled`, `device_authorized`, `device_renamed`, `device_revoked`.

All queries are parameterised and scoped by the owner email derived from the verified session cookie; enrollment is scoped by the device key and hashed pairing code.
