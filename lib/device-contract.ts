import { createHash, createPublicKey, randomBytes, randomInt, timingSafeEqual, verify as cryptoVerify } from "node:crypto"
import { validateDiagnosticProbe, type DiagnosticProbeId } from "./device-agent-policy.ts"
import { validateInspectionReport, type DeviceInspectionReport } from "./device-inspection.ts"

export { validateInspectionReport, type DeviceInspectionReport } from "./device-inspection.ts"

export const DEVICE_PLATFORMS = [
  { id: "windows", label: "Windows", variants: ["Windows 11", "Windows 10", "Windows desktop", "Windows laptop"] },
  { id: "linux", label: "Linux", variants: ["Kali Linux", "Kali Linux (WSL2)", "Ubuntu", "Debian", "Fedora", "Other Linux distribution"] },
  { id: "apple", label: "Apple", variants: ["iPhone", "iPad", "macOS (planned)"] },
  { id: "android", label: "Android", variants: ["Android smartphone", "Android tablet"] },
  { id: "other", label: "Other", variants: ["Smart TV", "Local-network device", "Other supported device"] },
] as const

export type DevicePlatform = (typeof DEVICE_PLATFORMS)[number]["id"]

export const DEVICE_STATUSES = ["awaiting_pairing", "paired", "authorized", "revoked"] as const
export type DeviceStatus = (typeof DEVICE_STATUSES)[number]

export const PERMISSION_PROFILES = {
  none: "No permissions granted",
  monitor: "Status reports only",
  standard: "Status reports and approved diagnostics",
} as const
export type PermissionProfile = keyof typeof PERMISSION_PROFILES

export const PAIRING_TTL_SECONDS = 10 * 60
export const PAIRING_MAX_ATTEMPTS = 5
const PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function isDevicePlatform(value: unknown): value is DevicePlatform {
  return typeof value === "string" && DEVICE_PLATFORMS.some((platform) => platform.id === value)
}

export function isPermissionProfile(value: unknown): value is PermissionProfile {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(PERMISSION_PROFILES, value)
}

export function isDeviceKey(value: unknown): value is string {
  return typeof value === "string" && UUID_PATTERN.test(value)
}

function allowedVariants(platform: DevicePlatform): readonly string[] {
  return DEVICE_PLATFORMS.find((entry) => entry.id === platform)?.variants ?? []
}

export type DeviceInput = {
  name: string
  platform: DevicePlatform
  platformDetail: string
  osVersion: string
}

export type ValidationResult<T> = { ok: true; value: T } | { ok: false; error: string }

export function validateDeviceInput(input: unknown): ValidationResult<DeviceInput> {
  if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, error: "Device details are required." }
  const record = input as Record<string, unknown>
  const name = typeof record.name === "string" ? record.name.trim() : ""
  if (name.length < 1 || name.length > 80) return { ok: false, error: "Device name must be 1–80 characters." }
  if (!isDevicePlatform(record.platform)) return { ok: false, error: "Choose a supported platform." }
  const platform = record.platform
  const platformDetail = typeof record.platformDetail === "string" ? record.platformDetail.trim() : ""
  if (!allowedVariants(platform).includes(platformDetail)) {
    return { ok: false, error: "Choose a supported device type for this platform." }
  }
  const osVersion = typeof record.osVersion === "string" ? record.osVersion.trim() : ""
  if (osVersion.length < 1 || osVersion.length > 60) return { ok: false, error: "Operating-system version must be 1–60 characters." }
  return { ok: true, value: { name, platform, platformDetail, osVersion } }
}

export function generatePairingCode(): string {
  let raw = ""
  for (let index = 0; index < 8; index++) raw += PAIRING_ALPHABET[randomInt(PAIRING_ALPHABET.length)]
  return `${raw.slice(0, 4)}-${raw.slice(4)}`
}

export function normalizePairingCode(value: string): string {
  return value.toUpperCase().replace(/[^A-Z0-9]/g, "")
}

export function hashPairingCode(value: string): string {
  return createHash("sha256").update(normalizePairingCode(value), "utf8").digest("hex")
}

export function pairingCodeMatches(value: string, expectedHash: string): boolean {
  if (normalizePairingCode(value).length !== 8) return false
  const expected = Buffer.from(expectedHash, "hex")
  const supplied = Buffer.from(hashPairingCode(value), "hex")
  return expected.length === supplied.length && timingSafeEqual(expected, supplied)
}

export function validateDevicePublicKey(value: unknown): ValidationResult<string | null> {
  if (value === undefined || value === null || value === "") return { ok: true, value: null }
  if (typeof value !== "string" || value.length > 2_000) return { ok: false, error: "Device public key is invalid." }
  try {
    const key = createPublicKey(value.replace(/\\n/g, "\n"))
    const algorithm = key.asymmetricKeyType
    if (algorithm === "ed25519") return { ok: true, value: key.export({ type: "spki", format: "pem" }).toString() }
    if (algorithm === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1") {
      return { ok: true, value: key.export({ type: "spki", format: "pem" }).toString() }
    }
    return { ok: false, error: "Device public key must be an Ed25519 or P-256 public key." }
  } catch {
    return { ok: false, error: "Device public key could not be parsed." }
  }
}

export function familyForDevice(platform: string, platformDetail?: string | null): "android" | "ios" | "other" {
  if (platform === "android") return "android"
  if (platform === "apple" && (platformDetail === "iPhone" || platformDetail === "iPad")) return "ios"
  return "other"
}

export function deriveConnectionState(
  device: { status: string; lastSeenAt: string | null },
  now = Date.now(),
): "online" | "offline" {
  if (device.status === "revoked" || !device.lastSeenAt) return "offline"
  const seen = Date.parse(device.lastSeenAt)
  return Number.isFinite(seen) && now - seen <= 5 * 60 * 1000 ? "online" : "offline"
}

/* ------------------------------------------------- enrolled device sessions */

/** Sliding device-session lifetime renewed by authenticated heartbeats. */
export const DEVICE_SESSION_TTL_SECONDS = 24 * 60 * 60
/** Absolute cap: a device must be re-enrolled by the owner after this. */
export const DEVICE_SESSION_MAX_SECONDS = 30 * 24 * 60 * 60
export const DEVICE_ACTION_TTL_SECONDS = 5 * 60
export const DEVICE_ACTIONS = {
  ping: "Round-trip connectivity check",
  notify: "Show a notification with an owner-written message",
  permission_report: "Report microphone, camera and notification permission states",
  diagnostic_probe: "Run an allowlisted read-only diagnostic probe on the companion agent",
} as const
export type DeviceActionType = keyof typeof DEVICE_ACTIONS
export const DEVICE_ACTION_STATUSES = ["pending", "executed", "declined", "expired", "cancelled"] as const
export type DeviceActionStatus = (typeof DEVICE_ACTION_STATUSES)[number]
export const DEVICE_CAPABILITY_KEYS = ["voiceInput", "cameraInput", "notifications", "pushRegistration", "hardwareBackedKeys", "installedApp"] as const
export type DeviceCapabilityKey = (typeof DEVICE_CAPABILITY_KEYS)[number]
export type DeviceCapabilities = Partial<Record<DeviceCapabilityKey, boolean>>
export const DEVICE_NETWORKS = ["wifi", "cellular", "ethernet", "offline", "unknown"] as const
export type DeviceNetwork = (typeof DEVICE_NETWORKS)[number]

export function generateDeviceToken(): string {
  return `whd_${randomBytes(32).toString("base64url")}`
}

export function hashDeviceToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex")
}

export function deviceTokenMatches(token: unknown, expectedHash: unknown): boolean {
  if (typeof token !== "string" || token.length < 24 || token.length > 160) return false
  if (typeof expectedHash !== "string" || !/^[0-9a-f]{64}$/i.test(expectedHash)) return false
  const expected = Buffer.from(expectedHash, "hex")
  const supplied = Buffer.from(hashDeviceToken(token), "hex")
  return expected.length === supplied.length && timingSafeEqual(expected, supplied)
}

/** Rolling expiry: now + 24h, never beyond issuedAt + 30 days. */
export function deviceSessionExpiry(issuedAtMs: number, nowMs = Date.now()): string {
  const absoluteCap = issuedAtMs + DEVICE_SESSION_MAX_SECONDS * 1000
  return new Date(Math.min(nowMs + DEVICE_SESSION_TTL_SECONDS * 1000, absoluteCap)).toISOString()
}

export function isDeviceActionType(value: unknown): value is DeviceActionType {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(DEVICE_ACTIONS, value)
}

export function validateCapabilities(value: unknown): ValidationResult<DeviceCapabilities> {
  if (value === undefined || value === null) return { ok: true, value: {} }
  if (typeof value !== "object" || Array.isArray(value)) return { ok: false, error: "Capabilities must be an object." }
  const record = value as Record<string, unknown>
  const keys = Object.keys(record)
  if (keys.length > DEVICE_CAPABILITY_KEYS.length) return { ok: false, error: "Unsupported capability report." }
  const result: DeviceCapabilities = {}
  for (const key of keys) {
    if (!(DEVICE_CAPABILITY_KEYS as readonly string[]).includes(key)) return { ok: false, error: "Unsupported capability report." }
    const flag = record[key]
    if (typeof flag !== "boolean") return { ok: false, error: "Capabilities must be booleans." }
    result[key as DeviceCapabilityKey] = flag
  }
  return { ok: true, value: result }
}

export type HeartbeatInput = {
  appVersion: string
  osVersion: string
  network: DeviceNetwork
  capabilities: DeviceCapabilities
  pushToken: string | null
  inspection: DeviceInspectionReport | null
}

export function validateHeartbeatInput(input: unknown): ValidationResult<HeartbeatInput> {
  if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, error: "Heartbeat payload is required." }
  const record = input as Record<string, unknown>
  const appVersion = typeof record.appVersion === "string" ? record.appVersion.trim() : ""
  if (appVersion.length < 1 || appVersion.length > 40 || !/^[a-zA-Z0-9._+-]+$/.test(appVersion)) {
    return { ok: false, error: "App version is invalid." }
  }
  const osVersion = typeof record.osVersion === "string" ? record.osVersion.trim() : ""
  if (osVersion.length > 60) return { ok: false, error: "Operating-system version is too long." }
  const network = record.network === undefined ? "unknown" : record.network
  if (typeof network !== "string" || !(DEVICE_NETWORKS as readonly string[]).includes(network)) {
    return { ok: false, error: "Network type is invalid." }
  }
  const capabilities = validateCapabilities(record.capabilities)
  if (!capabilities.ok) return failures(capabilities.error)
  let pushToken: string | null = null
  if (record.pushToken !== undefined && record.pushToken !== null && record.pushToken !== "") {
    if (typeof record.pushToken !== "string" || record.pushToken.length < 16 || record.pushToken.length > 2_048 || !/^[A-Za-z0-9._:-]+$/.test(record.pushToken)) {
      return { ok: false, error: "Push registration token is invalid." }
    }
    pushToken = record.pushToken
  }
  const inspection = validateInspectionReport(record.inspection)
  if (!inspection.ok) return { ok: false, error: inspection.error }
  return {
    ok: true,
    value: { appVersion, osVersion, network: network as DeviceNetwork, capabilities: capabilities.value, pushToken, inspection: inspection.value },
  }
}

export type DeviceActionInput = { type: DeviceActionType; message: string | null; probe: DiagnosticProbeId | null }

export function validateDeviceActionInput(input: unknown): ValidationResult<DeviceActionInput> {
  if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, error: "Action request is required." }
  const record = input as Record<string, unknown>
  if (record.confirmed !== true) return { ok: false, error: "Owner confirmation is required before an action can be queued." }
  if (!isDeviceActionType(record.type)) return { ok: false, error: "Unsupported device action." }
  if (record.type === "notify") {
    const message = typeof record.message === "string" ? record.message.trim() : ""
    if (message.length < 1 || message.length > 200 || /[\u0000-\u001f\u007f]/.test(message)) {
      return { ok: false, error: "Notification message must be 1–200 printable characters." }
    }
    return { ok: true, value: { type: "notify", message, probe: null } }
  }
  if (record.type === "diagnostic_probe") {
    const probe = validateDiagnosticProbe(record.probe)
    if (!probe.ok) return { ok: false, error: probe.error }
    return { ok: true, value: { type: "diagnostic_probe", message: null, probe: probe.value } }
  }
  return { ok: true, value: { type: record.type, message: null, probe: null } }
}

export function validateDeviceActionResponse(input: unknown, result: unknown): ValidationResult<{ actionId: string; decision: "accept" | "decline"; result: Record<string, unknown> | null }> {
  const record = input && typeof input === "object" && !Array.isArray(input) ? input as Record<string, unknown> : null
  if (!record || !isDeviceKey(record.actionId)) return { ok: false, error: "Action response is invalid." }
  if (record.decision !== "accept" && record.decision !== "decline") return { ok: false, error: "Decision must be accept or decline." }
  if (record.decision === "decline") return { ok: true, value: { actionId: record.actionId, decision: "decline", result: null } }
  if (result === undefined || result === null) return { ok: true, value: { actionId: record.actionId, decision: "accept", result: null } }
  if (typeof result !== "object" || Array.isArray(result)) return { ok: false, error: "Action result must be an object." }
  const serialized = JSON.stringify(result)
  if (serialized.length > 2_048) return { ok: false, error: "Action result is too large." }
  return { ok: true, value: { actionId: record.actionId, decision: "accept", result: result as Record<string, unknown> } }
}

export function validateVoiceTranscript(input: unknown): ValidationResult<string> {
  const record = input && typeof input === "object" && !Array.isArray(input) ? input as Record<string, unknown> : null
  const transcript = record && typeof record.transcript === "string" ? record.transcript.trim() : ""
  if (transcript.length < 1 || transcript.length > 2_000) return { ok: false, error: "Transcript must be 1–2000 characters." }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(transcript)) return { ok: false, error: "Transcript contains unsupported control characters." }
  return { ok: true, value: transcript }
}

/* ------------------------------------- hardware-backed keys and proof of key */

export const DEVICE_KEY_STORAGE = ["platform_authenticator", "webcrypto_nonextractable", "unknown"] as const
export type DeviceKeyStorage = (typeof DEVICE_KEY_STORAGE)[number]

export function validateKeyStorage(value: unknown): ValidationResult<DeviceKeyStorage> {
  if (value === undefined || value === null || value === "") return { ok: true, value: "unknown" }
  if (typeof value !== "string" || !(DEVICE_KEY_STORAGE as readonly string[]).includes(value)) {
    return { ok: false, error: "Unsupported device key storage type." }
  }
  return { ok: true, value: value as DeviceKeyStorage }
}

export function validatePlatformCredentialId(value: unknown): ValidationResult<string | null> {
  if (value === undefined || value === null || value === "") return { ok: true, value: null }
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{16,1024}$/.test(value)) {
    return { ok: false, error: "Platform credential id is invalid." }
  }
  return { ok: true, value }
}

export type EnrollmentMetadata = {
  inspection: DeviceInspectionReport | null
  keyStorage: DeviceKeyStorage
  platformCredentialId: string | null
}

export function validateEnrollmentMetadata(input: unknown): ValidationResult<EnrollmentMetadata> {
  const record = input && typeof input === "object" && !Array.isArray(input) ? input as Record<string, unknown> : {}
  const inspection = validateInspectionReport(record.inspection)
  if (!inspection.ok) return failures(inspection.error)
  const keyStorage = validateKeyStorage(record.keyStorage)
  if (!keyStorage.ok) return keyStorage
  const credentialId = validatePlatformCredentialId(record.platformCredentialId)
  if (!credentialId.ok) return credentialId
  if (keyStorage.value === "platform_authenticator" && credentialId.value === null) {
    return failures("A platform-authenticator enrollment must include its credential id.")
  }
  return { ok: true, value: { inspection: inspection.value, keyStorage: keyStorage.value, platformCredentialId: credentialId.value } }
}

/**
 * Signed heartbeats: when a device registered a public key, each heartbeat must
 * carry an ECDSA P-256 (or Ed25519) signature over this canonical message,
 * proving possession of the device key stored on the phone, not just the
 * bearer credential.
 */
export const DEVICE_HEARTBEAT_SIGNATURE_SKEW_MS = 5 * 60 * 1000
export const DEVICE_HEARTBEAT_MESSAGE_PREFIX = "whd-heartbeat:v1"

export function deviceHeartbeatMessage(deviceKey: string, timestamp: string, bodySha256: string): string {
  return `${DEVICE_HEARTBEAT_MESSAGE_PREFIX}\n${deviceKey}\n${timestamp}\n${bodySha256}`
}

export function verifyDeviceSignature(publicKeyPem: string, message: string, signatureBase64Url: unknown): boolean {
  if (typeof signatureBase64Url !== "string" || signatureBase64Url.length < 40 || signatureBase64Url.length > 400) return false
  if (!/^[A-Za-z0-9_-]+$/.test(signatureBase64Url)) return false
  try {
    const key = createPublicKey(publicKeyPem)
    const data = Buffer.from(message, "utf8")
    const signature = Buffer.from(signatureBase64Url, "base64url")
    if (key.asymmetricKeyType === "ed25519") return cryptoVerify(null, data, key, signature)
    if (key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1") {
      return cryptoVerify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, signature)
    }
    return false
  } catch {
    return false
  }
}

export type DeviceHeartbeatProof = {
  signature: string | null
  timestamp: string | null
  bodySha256: string | null
}

export function validateDeviceHeartbeatProof(
  publicKeyPem: string,
  deviceKey: string,
  proof: DeviceHeartbeatProof,
  now = Date.now(),
): boolean {
  const timestamp = typeof proof.timestamp === "string" ? proof.timestamp.trim() : ""
  const bodySha256 = typeof proof.bodySha256 === "string" ? proof.bodySha256 : ""
  if (!/^\d{13}$/.test(timestamp)) return false
  if (Math.abs(now - Number(timestamp)) > DEVICE_HEARTBEAT_SIGNATURE_SKEW_MS) return false
  if (!/^[0-9a-f]{64}$/.test(bodySha256)) return false
  return verifyDeviceSignature(publicKeyPem, deviceHeartbeatMessage(deviceKey, timestamp, bodySha256), proof.signature)
}

function failures<T>(error: string): ValidationResult<T> {
  return { ok: false, error }
}
