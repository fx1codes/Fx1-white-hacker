import { createHash, createPublicKey, randomInt, timingSafeEqual } from "node:crypto"

export const DEVICE_PLATFORMS = [
  { id: "windows", label: "Windows", variants: ["Windows 11", "Windows 10", "Windows desktop", "Windows laptop"] },
  { id: "linux", label: "Linux", variants: ["Kali Linux", "Ubuntu", "Debian", "Fedora", "Other Linux distribution"] },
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
    if (key.asymmetricKeyType !== "ed25519") return { ok: false, error: "Device public key must be an Ed25519 public key." }
    return { ok: true, value: key.export({ type: "spki", format: "pem" }).toString() }
  } catch {
    return { ok: false, error: "Device public key could not be parsed." }
  }
}

export function deriveConnectionState(
  device: { status: string; lastSeenAt: string | null },
  now = Date.now(),
): "online" | "offline" {
  if (device.status === "revoked" || !device.lastSeenAt) return "offline"
  const seen = Date.parse(device.lastSeenAt)
  return Number.isFinite(seen) && now - seen <= 5 * 60 * 1000 ? "online" : "offline"
}
