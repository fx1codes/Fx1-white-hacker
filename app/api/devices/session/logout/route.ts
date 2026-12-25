import { NextRequest } from "next/server.js"
import { json } from "../../../../../lib/api-helpers.ts"
import { extractDeviceCredential, recordAuditEvent, revokeDeviceSession } from "../../../../../lib/workstation-store.ts"

/**
 * Device-initiated logout: clears the device's session credential and returns
 * the device to `awaiting_pairing`. Reconnecting requires a fresh owner-issued
 * pairing code and a new owner authorization.
 */
export async function POST(request: NextRequest) {
  const { deviceKey, token } = extractDeviceCredential(request)
  if (!deviceKey || !token) return json({ error: "Device credential is invalid or session expired." }, 401)
  try {
    const result = await revokeDeviceSession(deviceKey, token)
    if (!result.ok) return json({ error: "Device credential is invalid or session expired." }, 401)
    await recordAuditEvent({
      actor: `device:${result.deviceId}`,
      category: "device",
      action: "device_logout",
      target: result.deviceId,
      outcome: "session_revoked",
      detail: { reenrollmentRequired: true },
    }).catch(() => undefined)
    return json({ loggedOut: true, reenrollmentRequired: true })
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}
