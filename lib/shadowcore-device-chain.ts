import { deviceSupportsRemoteActions } from "./device-agent-policy.ts"
import type { OwnerSessionScope } from "./owner-session-assertion.ts"

/**
 * WHITE HACKER → SHADOWCORE authorization chain for an owner-authorized device.
 *
 *   owner authentication in WHITE HACKER
 *     → local device/account permission verification
 *     → signed service request + owner-session assertion
 *     → SHADOWCORE HEART verification
 *     → BRAIN / MIND operation
 *     → authorization recheck (session still active, device still authorized)
 *     → audit
 *
 * This module contains the pure policy pieces so they can be tested without a
 * network or database. The route composes them with the existing HEART gate.
 */

export const DEVICE_CHAIN_STEP_IDS = [
  "owner_authentication",
  "signed_service_request",
  "heart_verification",
  "device_permission",
  "operation",
  "authorization_recheck",
  "audit",
] as const
export type DeviceChainStepId = (typeof DEVICE_CHAIN_STEP_IDS)[number]

export const DEVICE_CHAIN_STEP_LABELS: Record<DeviceChainStepId, string> = {
  owner_authentication: "WHITE HACKER owner authentication",
  signed_service_request: "Signed service request + owner assertion",
  heart_verification: "SHADOWCORE HEART verification",
  device_permission: "Device and account permission verification",
  operation: "Authorized SHADOWCORE operation",
  authorization_recheck: "Authorization recheck after the operation",
  audit: "Audit record",
}

export const DEVICE_CHAIN_ORDER: readonly DeviceChainStepId[] = DEVICE_CHAIN_STEP_IDS

export const DEVICE_SHADOWCORE_CAPABILITIES = {
  "brain:query": {
    label: "BRAIN reasoning query",
    description: "Runs a signed BRAIN query after the owner authorizes the device for SHADOWCORE capabilities.",
    scope: "brain:query",
    requiresQuery: true,
  },
  "learning:read": {
    label: "Approved knowledge snapshot",
    description: "Reads the governed MIND learning snapshot that SHADOWCORE provides to device-authorized services.",
    scope: "learning:read",
    requiresQuery: false,
  },
} as const satisfies Record<string, { label: string; description: string; scope: OwnerSessionScope; requiresQuery: boolean }>

export type DeviceShadowcoreCapability = keyof typeof DEVICE_SHADOWCORE_CAPABILITIES

export const DEVICE_SHADOWCORE_CAPABILITY_IDS = Object.keys(DEVICE_SHADOWCORE_CAPABILITIES) as DeviceShadowcoreCapability[]

export function isDeviceShadowcoreCapability(value: unknown): value is DeviceShadowcoreCapability {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(DEVICE_SHADOWCORE_CAPABILITIES, value)
}

export function shadowcoreScopeForDeviceCapability(capability: DeviceShadowcoreCapability): OwnerSessionScope {
  return DEVICE_SHADOWCORE_CAPABILITIES[capability].scope
}

/** Local device capability scopes granted by the owner's authorization profile. */
export const DEVICE_CAPABILITY_SCOPES: Record<string, readonly DeviceShadowcoreCapability[]> = {
  monitor: [],
  standard: ["brain:query", "learning:read"],
  none: [],
}

export type DeviceChainDevice = {
  id: string
  ownerEmail: string
  name: string
  platform: string
  platformDetail: string
  status: string
  permissionProfile: string
  revokedAt: string | null
}

export type DeviceChainDenialCode =
  | "device_not_found"
  | "cross_account"
  | "device_revoked"
  | "device_not_authorized"
  | "permission_denied"
  | "agent_required"
  | "session_expired"

export type DeviceCapabilityAuthorization =
  | {
      allowed: true
      deviceId: string
      capability: DeviceShadowcoreCapability
      scope: OwnerSessionScope
      profile: string
    }
  | {
      allowed: false
      code: DeviceChainDenialCode
      reason: string
    }

/**
 * Initial verification and the post-operation recheck both use this function.
 * The device must belong to the verified owner account, be owner-authorized,
 * not revoked, and carry a profile that grants the requested capability. A
 * Smart TV or other non-companion device can never reach this path because it
 * cannot be authorized with the standard profile.
 */
export function evaluateDeviceCapabilityAuthorization(input: {
  ownerEmail: string
  device: DeviceChainDevice | null | undefined
  capability: DeviceShadowcoreCapability
  now?: number
}): DeviceCapabilityAuthorization {
  const { ownerEmail, device, capability } = input
  if (!device) {
    return { allowed: false, code: "device_not_found", reason: "Device not found in this owner's registry." }
  }
  if (device.ownerEmail.trim().toLowerCase() !== ownerEmail.trim().toLowerCase()) {
    return { allowed: false, code: "cross_account", reason: "This device belongs to a different owner account." }
  }
  if (device.status === "revoked" || device.revokedAt !== null) {
    return { allowed: false, code: "device_revoked", reason: "This device has been revoked by the owner." }
  }
  if (device.status !== "authorized") {
    return { allowed: false, code: "device_not_authorized", reason: "The owner has not authorized this device." }
  }
  const granted = DEVICE_CAPABILITY_SCOPES[device.permissionProfile] ?? []
  if (!granted.includes(capability)) {
    return {
      allowed: false,
      code: "permission_denied",
      reason: "The device's permission profile does not grant this SHADOWCORE capability.",
    }
  }
  if (!deviceSupportsRemoteActions(device.platform, device.platformDetail)) {
    return {
      allowed: false,
      code: "agent_required",
      reason: "This device type has no companion or agent and cannot receive SHADOWCORE capabilities.",
    }
  }
  return {
    allowed: true,
    deviceId: device.id,
    capability,
    scope: shadowcoreScopeForDeviceCapability(capability),
    profile: device.permissionProfile,
  }
}

export type SessionFreshnessCheck =
  | { active: true; reference: string }
  | { active: false; reference: string | null }

/**
 * Recheck used after the SHADOWCORE operation: the owner session must still be
 * active and belong to the same session reference. Returns false if the
 * session expired, was revoked, or was replaced during the operation.
 */
export function sessionStillAuthorized(
  current: { email: string; reference: string; expiresAt: number } | null,
  expected: { ownerEmail: string; sessionReference: string; now?: number },
): boolean {
  if (!current) return false
  if (current.email.trim().toLowerCase() !== expected.ownerEmail.trim().toLowerCase()) return false
  if (current.reference !== expected.sessionReference) return false
  const expiresMs = current.expiresAt < 10_000_000_000 ? current.expiresAt * 1000 : current.expiresAt
  return expiresMs > (expected.now ?? Date.now())
}

export type DeviceChainStepState = "passed" | "failed" | "pending" | "skipped"

export type DeviceChainStep = {
  id: DeviceChainStepId
  label: string
  state: DeviceChainStepState
  detail: string
}

export function createChainSteps(): DeviceChainStep[] {
  return DEVICE_CHAIN_ORDER.map((id) => ({ id, label: DEVICE_CHAIN_STEP_LABELS[id], state: "pending", detail: "Not started." }))
}

export function updateChainStep(
  steps: DeviceChainStep[],
  id: DeviceChainStepId,
  state: DeviceChainStepState,
  detail: string,
): DeviceChainStep[] {
  return steps.map((step) => (step.id === id ? { ...step, state, detail } : step))
}
