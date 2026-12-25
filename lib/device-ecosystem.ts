import { deriveConnectionState } from "./device-contract.ts"
import { deviceSupportsRemoteActions } from "./device-agent-policy.ts"

/**
 * WHITE HACKER device ecosystem: the five target devices, how each one proves
 * its identity, what it may do once the owner approves it, and which parts
 * still depend on hardware or software that is not in this repository.
 *
 * Nothing here invents a device ID, a connection state or a capability. The
 * readiness matrix is derived only from registered device records.
 */

export const ECOSYSTEM_TARGET_IDS = [
  "windows_laptop",
  "kali_wsl2",
  "iphone",
  "itel_android",
  "samsung_ue37d6500",
] as const
export type EcosystemTargetId = (typeof ECOSYSTEM_TARGET_IDS)[number]

export type EcosystemEnrollmentMethod = "companion_pwa" | "companion_agent" | "none_available"
export type EcosystemPreparation = "companion_ready" | "agent_contract_ready" | "capability_profile_only"

export type EcosystemTarget = {
  id: EcosystemTargetId
  label: string
  modelNote: string
  platform: string
  platformDetails: readonly string[]
  enrollment: {
    method: EcosystemEnrollmentMethod
    preparation: EcosystemPreparation
    summary: string
    steps: readonly string[]
  }
  identityProof: string
  ownerApprovalRequired: true
  capabilities: readonly string[]
  unsupportedCapabilities: readonly string[]
  permissionScopes: readonly string[]
  permissionProfiles: { monitor: boolean; standard: boolean; note: string }
  revocation: string
  connectionStatusModel: string
  limitations: readonly string[]
  externalDependencies: readonly string[]
  research?: {
    summary: string
    supporting: readonly string[]
    verifiedOnPhysicalDevice: false
    investigatedAt: string
    enabledInWhiteHacker: false
  }
}

export const ECOSYSTEM_TARGETS: readonly EcosystemTarget[] = [
  {
    id: "windows_laptop",
    label: "Windows laptop",
    modelNote: "Windows 10 / Windows 11 laptop",
    platform: "windows",
    platformDetails: ["Windows 11", "Windows 10", "Windows laptop"],
    enrollment: {
      method: "companion_agent",
      preparation: "agent_contract_ready",
      summary: "Registered by the owner, then a Windows companion agent enrols with the one-time pairing code and its own P-256 device key.",
      steps: [
        "Owner registers the laptop in Device management and receives a device key and 10-minute pairing code.",
        "The Windows agent submits the code to /api/devices/enroll with a P-256 public key and its version, then stores the returned credential.",
        "Owner reviews the paired record and authorizes a permission profile.",
        "Every heartbeat is signed with the device key (whd-heartbeat:v1) and renews the 24-hour session.",
      ],
    },
    identityProof: "One-time owner-issued pairing code plus a device P-256/Ed25519 key; signed heartbeats prove possession on every report.",
    ownerApprovalRequired: true,
    capabilities: ["Signed status reports", "Runtime inspection fields the agent reports", "Allowlisted read-only diagnostic probes"],
    unsupportedCapabilities: ["Remote shell or arbitrary commands", "File transfer", "Screen capture or remote input", "Unattended elevation"],
    permissionScopes: ["device:status", "device:diagnostics", "agent:diagnostic"],
    permissionProfiles: {
      monitor: true,
      standard: true,
      note: "monitor = status reports only; standard = status reports plus allowlisted read-only diagnostic probes.",
    },
    revocation: "Owner revokes the record: credential hash cleared, pending actions cancelled and a signed revocation queued for SHADOWCORE.",
    connectionStatusModel: "Online when a signed heartbeat was received within the last 5 minutes; otherwise offline. Never reported online without a heartbeat.",
    limitations: [
      "The Windows companion agent is not shipped in this repository. The enrollment, signed-heartbeat and restricted-probe contracts are ready for it.",
      "No remote execution: the agent may only run the fixed read-only probes (os_identity, network_interfaces, disk_usage, uptime).",
    ],
    externalDependencies: ["A Windows laptop running the companion agent (to be built separately)."],
  },
  {
    id: "kali_wsl2",
    label: "Kali Linux / WSL2",
    modelNote: "Kali Linux host or Kali Linux running under WSL2",
    platform: "linux",
    platformDetails: ["Kali Linux", "Kali Linux (WSL2)"],
    enrollment: {
      method: "companion_agent",
      preparation: "agent_contract_ready",
      summary: "Authenticated Linux companion agent enrolled with the owner-issued pairing code and a P-256 device key; command access is restricted to named read-only probes.",
      steps: [
        "Owner registers the Linux device (Kali Linux or Kali Linux (WSL2)) and receives the device key and pairing code.",
        "The Linux agent posts the pairing code and its P-256 public key to /api/devices/enroll.",
        "Owner authorizes the standard profile, which unlocks the restricted probe set only.",
        "Under WSL2 the agent uses outbound HTTPS polling; no inbound listener or port forwarding is required.",
      ],
    },
    identityProof: "One-time pairing code plus a device P-256/Ed25519 key generated inside the Linux environment; signed heartbeats for every report.",
    ownerApprovalRequired: true,
    capabilities: ["Signed status reports", "Allowlisted read-only diagnostic probes", "Restricted command permission scope (agent:diagnostic)"],
    unsupportedCapabilities: ["Arbitrary shell commands", "Interactive terminal", "Sudo or privileged operations", "Raw network scanning or packet capture"],
    permissionScopes: ["device:status", "device:diagnostics", "agent:diagnostic"],
    permissionProfiles: {
      monitor: true,
      standard: true,
      note: "Only the standard profile enables the restricted command permission scope; even then only named probes with no arguments are accepted.",
    },
    revocation: "Owner revokes the record: credential hash cleared, pending probes cancelled and a signed revocation queued for SHADOWCORE.",
    connectionStatusModel: "Online when a signed heartbeat was received within the last 5 minutes; otherwise offline.",
    limitations: [
      "The Linux companion agent is not shipped in this repository; the enrollment, signed-heartbeat and restricted-command contracts are ready for it.",
      "Restricted command permissions are an allowlist of read-only probes. Any other probe id, argument or free-form command is rejected server-side.",
    ],
    externalDependencies: ["A Kali Linux or WSL2 environment running the companion agent (to be built separately)."],
  },
  {
    id: "iphone",
    label: "iPhone",
    modelNote: "iPhone (iOS Safari, installable companion)",
    platform: "apple",
    platformDetails: ["iPhone"],
    enrollment: {
      method: "companion_pwa",
      preparation: "companion_ready",
      summary: "The /companion web app on the iPhone enrols with the QR code, inspects the physical device at runtime and registers a P-256 device key (plus a Secure Enclave platform credential when available).",
      steps: [
        "Owner registers the iPhone in Device management and gets a QR code.",
        "Scanning the QR opens /companion with the one-time pairing code and device key.",
        "The companion runs runtime inspection, submits the enrollment request and stores its credential in IndexedDB.",
        "Owner authorizes monitor or standard in Device management; signed heartbeats then report status.",
      ],
    },
    identityProof: "One-time pairing code plus a non-extractable P-256 WebCrypto key; optional WebAuthn platform credential held by the Secure Enclave; signed heartbeats.",
    ownerApprovalRequired: true,
    capabilities: ["Signed status reports", "Runtime device inspection", "Foreground notifications when granted", "Voice transcript on explicit tap (standard)"],
    unsupportedCapabilities: ["Native APK/IPA capabilities", "Background push (no APNs/VAPID configured)", "Arbitrary iOS API access", "Per-request Secure Enclave assertions"],
    permissionScopes: ["device:status", "device:diagnostics", "device:voice"],
    permissionProfiles: { monitor: true, standard: true, note: "monitor = status reports only; standard = status reports plus approved diagnostics and explicit-tap voice transcripts." },
    revocation: "Owner revocation clears the credential and push data immediately, cancels pending actions and queues a signed SHADOWCORE revocation.",
    connectionStatusModel: "Online when a signed heartbeat was received within the last 5 minutes; offline once that window passes.",
    limitations: [
      "Companion is an installable web app, not a native IPA.",
      "Add to Home Screen is required for web notifications on iOS 16.4+.",
      "Physical iPhone verification is pending until the owner opens the companion on the phone.",
    ],
    externalDependencies: ["Physical iPhone (Safari) to complete enrollment and verify reported capabilities."],
  },
  {
    id: "itel_android",
    label: "itel Android phone",
    modelNote: "itel Android smartphone (e.g. itel A60s / A662LM)",
    platform: "android",
    platformDetails: ["Android smartphone"],
    enrollment: {
      method: "companion_pwa",
      preparation: "companion_ready",
      summary: "The /companion web app on the itel phone enrols with the QR code, inspects the phone at runtime and registers a P-256 device key (plus an Android Keystore platform credential when available).",
      steps: [
        "Owner registers the Android smartphone in Device management and gets a QR code.",
        "Scanning the QR opens /companion with the one-time pairing code and device key.",
        "The companion runs runtime inspection, submits the enrollment request and stores its credential in IndexedDB.",
        "Owner authorizes monitor or standard in Device management; signed heartbeats then report status.",
      ],
    },
    identityProof: "One-time pairing code plus a non-extractable P-256 WebCrypto key; optional WebAuthn platform credential backed by the Android Keystore; signed heartbeats.",
    ownerApprovalRequired: true,
    capabilities: ["Signed status reports", "Runtime device inspection", "Foreground notifications and speech recognition via the browser", "Voice transcript on explicit tap (standard)"],
    unsupportedCapabilities: ["Native APK capabilities", "Background push (no FCM/VAPID configured)", "Arbitrary Android API access", "Per-request Keystore assertions"],
    permissionScopes: ["device:status", "device:diagnostics", "device:voice"],
    permissionProfiles: { monitor: true, standard: true, note: "monitor = status reports only; standard = status reports plus approved diagnostics and explicit-tap voice transcripts." },
    revocation: "Owner revocation clears the credential and push data immediately, cancels pending actions and queues a signed SHADOWCORE revocation.",
    connectionStatusModel: "Online when a signed heartbeat was received within the last 5 minutes; offline once that window passes.",
    limitations: [
      "Companion is an installable web app (PWA), not a native APK.",
      "Phone model, Android version and key storage are recorded only from the phone's own runtime inspection.",
      "Physical itel A60s (A662LM) verification is pending until the owner opens the companion on the phone.",
    ],
    externalDependencies: ["Physical itel Android phone (Chrome) to complete enrollment and verify reported capabilities."],
  },
  {
    id: "samsung_ue37d6500",
    label: "Samsung UE37D6500 Smart TV",
    modelNote: "Samsung UE37D6500 — 2011 37-inch D-series Smart TV",
    platform: "other",
    platformDetails: ["Smart TV"],
    enrollment: {
      method: "none_available",
      preparation: "capability_profile_only",
      summary: "The TV cannot run the web companion or the device agent. It can be registered as a Smart TV record and reviewed, but there is no device-side proof of possession yet, so it cannot reach paired/authorized without physical verification.",
      steps: [
        "Owner registers a Smart TV record (monitor profile is the maximum available).",
        "No enrollment endpoint is available for the TV: the pairing code cannot be redeemed by the TV itself.",
        "Local-network interface research is recorded below; any future interface must be verified against the physical TV before it is enabled.",
      ],
    },
    identityProof: "None implemented yet. The TV has no companion or agent to prove possession of a pairing code, so the record stays awaiting pairing until a supported interface is verified on the physical unit.",
    ownerApprovalRequired: true,
    capabilities: [
      "AllShare / DLNA media playback (native TV feature; not controlled by WHITE HACKER)",
      "Smart Hub apps (native TV feature)",
    ],
    unsupportedCapabilities: [
      "SmartThings (not supported on 2011 D-series hardware)",
      "Tizen WebSocket remote-control API on port 8002 (not available on this generation)",
      "Installing the WHITE HACKER companion or agent",
      "Signed heartbeats, runtime inspection or permission reports",
      "Remote actions, unrestricted remote control or command execution",
    ],
    permissionScopes: ["device:status"],
    permissionProfiles: {
      monitor: true,
      standard: false,
      note: "Only monitor is available, because no remote-action channel exists for this device type.",
    },
    revocation: "Owner revokes the record immediately; no credential exists to clear and any queued revocation is propagated to SHADOWCORE.",
    connectionStatusModel: "Unknown until a real device-side report exists. The TV never reports heartbeat data, so it is shown as offline/unknown rather than guessed.",
    limitations: [
      "2011 D-series hardware: SmartThings and the Tizen remote-control API are not available.",
      "Public community bindings use the legacy network remote protocol on TCP port 55000 (HTTP-like requests with an on-screen Allow prompt on the TV). This is a research candidate only — not enabled, and not verified on this TV.",
      "Any future integration must remain read-only/capability-reporting first and must never enable unrestricted control.",
    ],
    externalDependencies: [
      "Physical Samsung UE37D6500 on the local network to verify firmware, TCP 55000 behaviour and the on-screen Allow prompt.",
      "A deliberate product decision before any TV control interface is implemented.",
    ],
    research: {
      summary: "The UE37D6500 is a 2011 37-inch D-series LED Smart TV with Smart Hub, Wi-Fi/Ethernet and AllShare/DLNA playback. Public compatibility guidance indicates SmartThings and the Tizen remote-control WebSocket API are not available on 2011 D-series hardware; community bindings for this generation use the legacy network remote protocol on TCP port 55000 behind an on-screen Allow prompt. Nothing has been tested against this physical TV, and no TV control is enabled in WHITE HACKER.",
      supporting: [
        "Samsung UE37D6500 product/support documentation (2011 D-series, Smart Hub, AllShare).",
        "Public SmartThings TV compatibility guidance: supported models begin with later generations, not 2011 D-series.",
        "openHAB Samsung TV binding documentation for the legacy TCP 55000 protocol and the TV-side Allow prompt.",
      ],
      verifiedOnPhysicalDevice: false,
      investigatedAt: "2026-12-25",
      enabledInWhiteHacker: false,
    },
  },
]

export function ecosystemTargetById(id: EcosystemTargetId): EcosystemTarget {
  const target = ECOSYSTEM_TARGETS.find((entry) => entry.id === id)
  if (!target) throw new Error(`Unknown ecosystem target: ${id}`)
  return target
}

export type EcosystemDeviceRecord = {
  id: string
  name: string
  platform: string
  platformDetail: string
  status: string
  permissionProfile: string
  lastSeenAt: string | null
  registeredAt: string
  platformVerified: boolean
  ownerEmail: string
}

function targetMatchesDevice(target: EcosystemTarget, device: Pick<EcosystemDeviceRecord, "platform" | "platformDetail">): boolean {
  if (device.platform !== target.platform) return false
  return target.platformDetails.includes(device.platformDetail)
}

export type EcosystemConnection = "online" | "offline" | "unknown"

export type EcosystemReadinessEntry = {
  targetId: EcosystemTargetId
  label: string
  platform: string
  platformDetails: readonly string[]
  enrollmentMethod: EcosystemEnrollmentMethod
  preparation: EcosystemPreparation
  registered: boolean
  deviceId: string | null
  deviceName: string | null
  state: "not_registered" | string
  connection: EcosystemConnection
  lastSeenAt: string | null
  permissionProfile: string | null
  platformVerified: boolean
  pendingOwnerApproval: boolean
  shadowcoreCapable: boolean
  note: string
}

export type EcosystemSummary = {
  targets: number
  registered: number
  authorized: number
  online: number
  pendingApproval: number
}

/**
 * Maps registered device records to the five ecosystem targets. A target with
 * no matching record is reported `not_registered` with no device ID and an
 * `unknown` connection — nothing is inferred.
 */
export function deriveEcosystemReadiness(
  devices: readonly EcosystemDeviceRecord[],
  now = Date.now(),
): { entries: EcosystemReadinessEntry[]; summary: EcosystemSummary } {
  const entries: EcosystemReadinessEntry[] = ECOSYSTEM_TARGETS.map((target) => {
    const matches = devices
      .filter((device) => targetMatchesDevice(target, device))
      .sort((a, b) => Date.parse(b.registeredAt) - Date.parse(a.registeredAt))
    const device = matches[0]
    if (!device) {
      return {
        targetId: target.id,
        label: target.label,
        platform: target.platform,
        platformDetails: target.platformDetails,
        enrollmentMethod: target.enrollment.method,
        preparation: target.enrollment.preparation,
        registered: false,
        deviceId: null,
        deviceName: null,
        state: "not_registered",
        connection: "unknown",
        lastSeenAt: null,
        permissionProfile: null,
        platformVerified: false,
        pendingOwnerApproval: false,
        shadowcoreCapable: false,
        note: "No device record registered for this target yet. No device ID or connection state is inferred.",
      }
    }
    const supportsActions = deviceSupportsRemoteActions(device.platform, device.platformDetail)
    const pendingOwnerApproval = device.status === "awaiting_pairing" || device.status === "paired"
    const shadowcoreCapable = device.status === "authorized" && device.permissionProfile === "standard" && supportsActions
    const connection: EcosystemConnection = device.status === "revoked" || device.status === "awaiting_pairing"
      ? "unknown"
      : deriveConnectionState({ status: device.status, lastSeenAt: device.lastSeenAt }, now)
    return {
      targetId: target.id,
      label: target.label,
      platform: target.platform,
      platformDetails: target.platformDetails,
      enrollmentMethod: target.enrollment.method,
      preparation: target.enrollment.preparation,
      registered: true,
      deviceId: device.id,
      deviceName: device.name,
      state: device.status,
      connection,
      lastSeenAt: device.lastSeenAt,
      permissionProfile: device.permissionProfile,
      platformVerified: device.platformVerified,
      pendingOwnerApproval,
      shadowcoreCapable,
      note: device.status === "awaiting_pairing"
        ? target.enrollment.method === "none_available"
          ? "Registered but no device-side enrollment path exists for this device type; it remains awaiting pairing."
          : "Registered; waiting for the device to redeem its one-time pairing code."
        : device.status === "paired"
          ? "Device proved its pairing code; owner authorization is still required."
          : device.status === "authorized"
            ? shadowcoreCapable
              ? "Owner-authorized with the standard profile; eligible for owner-mediated SHADOWCORE capability requests."
              : "Owner-authorized; not eligible for SHADOWCORE capability requests under the current profile."
            : device.status === "revoked"
              ? "Revoked by the owner; all permissions cleared."
              : "Record present.",
    }
  })
  const summary: EcosystemSummary = {
    targets: entries.length,
    registered: entries.filter((entry) => entry.registered).length,
    authorized: entries.filter((entry) => entry.state === "authorized").length,
    online: entries.filter((entry) => entry.connection === "online").length,
    pendingApproval: entries.filter((entry) => entry.pendingOwnerApproval).length,
  }
  return { entries, summary }
}

export function describeEcosystemTargets(): EcosystemTarget[] {
  return ECOSYSTEM_TARGETS.map((target) => ({ ...target }))
}
