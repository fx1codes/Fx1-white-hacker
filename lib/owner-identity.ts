import { createHash } from "node:crypto"
import { configuredAdminEmail } from "./admin-identity.ts"

/**
 * Owner identity recognition.
 *
 * WHITE HACKER has exactly one human account: the configured owner, who is the
 * primary administrator. Recognition is derived server-side from the verified
 * session record plus the configured owner identity. Nothing supplied by a
 * browser (email field, role flag, header) is ever trusted as proof.
 */

if (typeof window !== "undefined") {
  throw new Error("Owner identity recognition is server-only.")
}

export const PRINCIPAL_KINDS = ["owner", "administrator", "user", "guest", "device"] as const
export type PrincipalKind = (typeof PRINCIPAL_KINDS)[number]

export type PrincipalClassification = {
  kind: PrincipalKind
  label: string
  administrator: boolean
  primaryAdministrator: boolean
  ownerAccess: boolean
  description: string
}

export const PRINCIPAL_CLASSIFICATIONS: Record<PrincipalKind, PrincipalClassification> = {
  owner: {
    kind: "owner",
    label: "Owner",
    administrator: true,
    primaryAdministrator: true,
    ownerAccess: true,
    description: "The single configured account owner, recognised as primary administrator after password verification, an active signed server session and a server-side identity match.",
  },
  administrator: {
    kind: "administrator",
    label: "Administrator",
    administrator: true,
    primaryAdministrator: false,
    ownerAccess: true,
    description: "Reserved for delegated administrators. WHITE HACKER does not create delegated administrators; only the configured owner is recognised.",
  },
  user: {
    kind: "user",
    label: "Ordinary user",
    administrator: false,
    primaryAdministrator: false,
    ownerAccess: false,
    description: "WHITE HACKER has no ordinary user accounts. Any authenticated account that is not the configured owner is denied every workstation route.",
  },
  guest: {
    kind: "guest",
    label: "Guest",
    administrator: false,
    primaryAdministrator: false,
    ownerAccess: false,
    description: "An unauthenticated browser is a guest. It can only reach the sign-in page and every workstation API answers 401.",
  },
  device: {
    kind: "device",
    label: "Enrolled device",
    administrator: false,
    primaryAdministrator: false,
    ownerAccess: false,
    description: "An enrolled device authenticates with its own device key, bearer credential and signed heartbeats. It never gains owner or administrator privileges.",
  },
}

export function describePrincipalClassifications(): PrincipalClassification[] {
  return PRINCIPAL_KINDS.map((kind) => PRINCIPAL_CLASSIFICATIONS[kind])
}

export const OWNER_PRIVILEGES = [
  "owner:identity:recognize",
  "owner:sessions:manage",
  "owner:devices:manage",
  "owner:device:authorize",
  "owner:device:revoke",
  "owner:fresh:authorize",
  "shadowcore:owner:assert",
  "shadowcore:config:write",
] as const

export const OWNER_PROOF_CHAIN = [
  "Configured owner email (FX1_ADMIN_EMAIL) is the only accepted account",
  "Scrypt-hashed owner password verified at sign-in",
  "HMAC-SHA256 signed session cookie verified on every request",
  "Active session record checked in the auth store (revocation and expiry enforced)",
] as const

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const ACCOUNT_ID_PATTERN = /^fx1_[a-f0-9]{64}$/

export type OwnerRecognitionEnvironment = {
  FX1_ADMIN_EMAIL?: string
  FX1_ACCOUNT_ID?: string
}

export type OwnerSessionInput = {
  email: string
  reference: string
  expiresAt: number | string
  deviceId: string | null
}

export type OwnerRecognitionState =
  | "recognized"
  | "not_authenticated"
  | "unconfigured"
  | "not_owner"
  | "session_expired"

export type OwnerRecognition = {
  recognized: boolean
  state: OwnerRecognitionState
  principalKind: "owner"
  role: "owner"
  administrator: boolean
  primaryAdministrator: boolean
  ownerEmail: string | null
  accountId: string | null
  accountSource: "configured" | "derived" | "unavailable"
  session: {
    reference: string
    expiresAt: string
    expiresInSeconds: number
    rememberedDevice: boolean
  } | null
  privileges: string[]
  proof: string[]
  detail: string
}

function ownerEmailFromEnv(env?: OwnerRecognitionEnvironment): string | null {
  if (!env) return configuredAdminEmail()
  const value = env.FX1_ADMIN_EMAIL?.trim().toLowerCase()
  if (!value || value.length > 254 || !EMAIL_PATTERN.test(value)) return null
  return value
}

function resolveAccountId(ownerEmail: string, env?: OwnerRecognitionEnvironment): Pick<OwnerRecognition, "accountId" | "accountSource"> {
  const candidate = env ? env.FX1_ACCOUNT_ID : process.env.FX1_ACCOUNT_ID
  if (candidate !== undefined) {
    const trimmed = candidate.trim()
    if (ACCOUNT_ID_PATTERN.test(trimmed)) return { accountId: trimmed, accountSource: "configured" }
  }
  const digest = createHash("sha256").update(`fx1-account-v1\0${ownerEmail}`, "utf8").digest("hex")
  return { accountId: `fx1_${digest}`, accountSource: "derived" }
}

function expiresAtMillis(value: number | string): number {
  if (typeof value === "number") {
    // Session expiries are Unix seconds; guard against millisecond values passed by mistake.
    return value < 10_000_000_000 ? value * 1000 : value
  }
  return Date.parse(value)
}

function unauthenticated(
  state: OwnerRecognitionState,
  ownerEmail: string | null,
  detail: string,
): OwnerRecognition {
  return {
    recognized: false,
    state,
    principalKind: "owner",
    role: "owner",
    administrator: false,
    primaryAdministrator: false,
    ownerEmail,
    accountId: null,
    accountSource: "unavailable",
    session: null,
    privileges: [],
    proof: [...OWNER_PROOF_CHAIN],
    detail,
  }
}

/**
 * Recognises the owner from a server-verified session snapshot. The caller must
 * already have validated the session cookie; this function additionally proves
 * that the session subject is the configured owner and has not expired.
 */
export function recognizeOwner(input: OwnerRecognitionInput = {}): OwnerRecognition {
  const now = input.now ?? Date.now()
  const configuredEmail = ownerEmailFromEnv(input.env)
  if (!configuredEmail) {
    return unauthenticated("unconfigured", null, "Owner identity is not configured on this deployment (FX1_ADMIN_EMAIL is missing or invalid).")
  }
  const session = input.session
  if (!session) {
    return unauthenticated("not_authenticated", configuredEmail, "No verified owner session is present.")
  }
  const sessionEmail = session.email.trim().toLowerCase()
  if (sessionEmail !== configuredEmail) {
    return unauthenticated("not_owner", configuredEmail, "The verified session does not belong to the configured owner account.")
  }
  const expiresMs = expiresAtMillis(session.expiresAt)
  if (!Number.isFinite(expiresMs) || expiresMs <= now) {
    return unauthenticated("session_expired", configuredEmail, "The owner session has expired.")
  }
  const { accountId, accountSource } = resolveAccountId(configuredEmail, input.env)
  const expiresInSeconds = Math.max(0, Math.floor((expiresMs - now) / 1000))
  return {
    recognized: true,
    state: "recognized",
    principalKind: "owner",
    role: "owner",
    administrator: true,
    primaryAdministrator: true,
    ownerEmail: configuredEmail,
    accountId,
    accountSource,
    session: {
      reference: session.reference,
      expiresAt: new Date(expiresMs).toISOString(),
      expiresInSeconds,
      rememberedDevice: session.deviceId !== null,
    },
    privileges: [...OWNER_PRIVILEGES],
    proof: [...OWNER_PROOF_CHAIN],
    detail: "Recognised as the configured FX1 account owner and primary administrator.",
  }
}

export type OwnerRecognitionInput = {
  session?: OwnerSessionInput | null
  now?: number
  env?: OwnerRecognitionEnvironment
}

export type DevicePrincipalDescription = {
  kind: "device"
  deviceId: string
  ownerEmail: string
  status: string
  permissionProfile: string
  ownerAccess: false
  administrator: false
  scopes: string[]
}

/**
 * Describes a device identity so callers can prove it is kept separate from the
 * owner: a device never receives owner/admin access, regardless of its status.
 */
export function describeDevicePrincipal(device: {
  id: string
  ownerEmail: string
  status: string
  permissionProfile: string
}): DevicePrincipalDescription {
  const scopes = device.status === "authorized"
    ? device.permissionProfile === "standard"
      ? ["device:status", "device:diagnostics"]
      : device.permissionProfile === "monitor"
        ? ["device:status"]
        : []
    : []
  return {
    kind: "device",
    deviceId: device.id,
    ownerEmail: device.ownerEmail,
    status: device.status,
    permissionProfile: device.permissionProfile,
    ownerAccess: false,
    administrator: false,
    scopes,
  }
}
