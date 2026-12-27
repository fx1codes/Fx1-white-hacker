/**
 * Shared fresh-authorization contract for the owner step-up flow.
 * Safe to import from client components (no Node.js modules).
 */

export const OWNER_REAUTH_HEADER = "x-fx1-owner-reauth"
export const OWNER_REAUTH_HEADER_DISPLAY = "X-FX1-Owner-Reauth"
export const OWNER_FRESH_AUTH_TTL_SECONDS = 300

export const OWNER_FRESH_AUTH_PURPOSES = {
  "device:authorize": {
    label: "Authorize a device",
    description: "Granting a paired device a permission profile is a sensitive owner operation.",
  },
  "device:revoke": {
    label: "Revoke a device",
    description: "Revoking a device clears its credential and cancels pending actions immediately.",
  },
  "device:capability_request": {
    label: "Request a SHADOWCORE capability for a device",
    description: "A signed SHADOWCORE request is issued on the owner's behalf for an authorized device.",
  },
  "device:action_queue": {
    label: "Queue an approved device action",
    description: "Queueing an action sends an instruction that the device holder must confirm.",
  },
  "session:revoke": {
    label: "Revoke an owner session",
    description: "Ending another session signs that browser out immediately.",
  },
  "session:revoke_others": {
    label: "Revoke all other owner sessions",
    description: "Every other active owner session is signed out immediately.",
  },
  "session:revoke_remembered_device": {
    label: "Forget a remembered device",
    description: "The browser loses its ability to renew the owner session.",
  },
  "shadowcore:config_write": {
    label: "Change SHADOWCORE configuration",
    description: "Encrypted service credentials can be written or cleared.",
  },
  "shadowcore:delete_permission": {
    label: "Grant or revoke the learning:delete permission",
    description: "learning:delete allows irreversible deletion of MIND learning records. It is never enabled by default and never inferred from learning:review. Grants and revocations are audited.",
  },
  "learning:record_delete": {
    label: "Delete a learning record",
    description: "Deleting a MIND learning record is irreversible. The request is only sent when SHADOWCORE HEART confirms the explicitly granted learning:delete permission for this owner session.",
  },
  "engine:config_write": {
    label: "Change local engine URL or token",
    description: "The server sends FX1_LOCAL_API_TOKEN only to the configured engine origin, so changing the engine URL or token is a sensitive owner operation.",
  },
  "command_centre:verify_device": {
    label: "Send a SHADOWCORE Command Centre verify-device command",
    description: "A signed verify-device command is sent to SHADOWCORE for an owner-authorized device.",
  },
} as const

export type FreshAuthPurpose = keyof typeof OWNER_FRESH_AUTH_PURPOSES

export const FRESH_AUTH_PURPOSES = Object.keys(OWNER_FRESH_AUTH_PURPOSES) as FreshAuthPurpose[]

export function isFreshAuthPurpose(value: unknown): value is FreshAuthPurpose {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(OWNER_FRESH_AUTH_PURPOSES, value)
}

export function describeFreshAuthPurpose(purpose: FreshAuthPurpose): { label: string; description: string } {
  return OWNER_FRESH_AUTH_PURPOSES[purpose]
}

/** Operations that always require a fresh (step-up) owner authorization. */
export const SENSITIVE_OWNER_OPERATIONS: Array<{ operation: string; purpose: FreshAuthPurpose }> = [
  { operation: "PATCH /api/devices/:id (authorize)", purpose: "device:authorize" },
  { operation: "PATCH /api/devices/:id (revoke)", purpose: "device:revoke" },
  { operation: "POST /api/devices/:id/actions", purpose: "device:action_queue" },
  { operation: "POST /api/devices/:id/capabilities", purpose: "device:capability_request" },
  { operation: "POST /api/shadowcore/command-centre", purpose: "command_centre:verify_device" },
  { operation: "POST/DELETE /api/shadowcore/config (engineUrl / localEngineToken)", purpose: "engine:config_write" },
  { operation: "POST/DELETE /api/shadowcore/config (learning:delete grant or revocation)", purpose: "shadowcore:delete_permission" },
  { operation: "DELETE /api/learning/:recordId", purpose: "learning:record_delete" },
  { operation: "POST /api/admin/sessions (revoke-session)", purpose: "session:revoke" },
  { operation: "POST /api/admin/sessions (revoke-other-sessions)", purpose: "session:revoke_others" },
  { operation: "POST /api/admin/sessions (revoke-remembered-device)", purpose: "session:revoke_remembered_device" },
]
