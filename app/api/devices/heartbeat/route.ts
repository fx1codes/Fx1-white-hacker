import { NextRequest } from "next/server.js"
import { json, readJsonObject } from "../../../../lib/api-helpers.ts"
import { extractDeviceCredential, recordDeviceHeartbeat } from "../../../../lib/workstation-store.ts"

/**
 * Companion heartbeat. Authenticated only by the device's own key + bearer
 * credential issued at enrollment — an owner browser session is never accepted
 * here. A paired-but-unauthorized device may report status, but receives no
 * owner-approved actions until the owner authorizes it.
 */
export async function POST(request: NextRequest) {
  const contentType = request.headers.get("content-type") ?? ""
  if (!contentType.toLowerCase().startsWith("application/json")) {
    return json({ error: "Content-Type must be application/json." }, 415)
  }
  const body = await readJsonObject(request, 8_192)
  if (!body.ok) return body.response
  const { deviceKey, token } = extractDeviceCredential(request)
  if (!deviceKey || !token) return json({ error: "Device credential is invalid or session expired." }, 401)

  try {
    const proof = {
      signature: request.headers.get("x-device-signature"),
      timestamp: request.headers.get("x-device-timestamp"),
      bodySha256: body.rawSha256,
    }
    const result = await recordDeviceHeartbeat(deviceKey, token, body.value, proof)
    if (!result.ok) {
      if (result.reason === "invalid_request") return json({ error: "Heartbeat payload is invalid or its inspection does not match the registered platform." }, 400)
      if (result.reason === "invalid_signature") return json({ error: "Device signature is missing or invalid. Use the companion that holds this device's key." }, 401)
      if (result.reason === "replayed_heartbeat") {
        return json({ error: "Heartbeat timestamp has already been used. Replayed or out-of-order signed heartbeats are rejected." }, 409)
      }
      if (result.reason === "invalid_or_expired_credential") {
        return json({ error: "Device credential is invalid or session expired." }, 401)
      }
      return json({ error: "Device is not enrolled. Ask the owner for a new pairing code." }, 409)
    }
    return json({
      deviceId: result.device.id,
      name: result.device.name,
      platform: result.device.platform,
      platformDetail: result.device.platformDetail,
      platformFamily: result.device.platformFamily,
      platformVerified: result.platformVerified,
      keyStorage: result.keyStorage,
      status: result.device.status,
      authorized: result.authorized,
      permissionProfile: result.device.permissionProfile,
      connection: "online",
      lastSeenAt: result.device.lastSeenAt,
      tokenExpiresAt: result.tokenExpiresAt,
      requiresSignedHeartbeats: result.device.hasPublicKey,
      pendingActions: result.pendingActions.map((action) => ({
        id: action.id,
        type: action.actionType,
        message: action.message,
        probe: action.probe,
        expiresAt: action.expiresAt,
      })),
    })
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}
