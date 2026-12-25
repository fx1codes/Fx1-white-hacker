import { NextRequest } from "next/server.js"
import { json, readJsonObject } from "../../../../lib/api-helpers.ts"
import { enrollDevice, recordAuditEvent } from "../../../../lib/workstation-store.ts"

/**
 * Device-side enrollment endpoint. A device (or its companion agent) proves
 * possession of the short-lived pairing code the owner generated for its device
 * key. Enrollment moves the device to `paired`; authorization stays an explicit
 * owner action. This endpoint uses the pairing code as its credential and never
 * accepts the owner's browser session.
 */
export async function POST(request: NextRequest) {
  const contentType = request.headers.get("content-type") ?? ""
  if (!contentType.toLowerCase().startsWith("application/json")) {
    return json({ error: "Content-Type must be application/json." }, 415)
  }
  const body = await readJsonObject(request, 8_192)
  if (!body.ok) return body.response

  try {
    const result = await enrollDevice({
      deviceKey: body.value.deviceKey,
      pairingCode: body.value.pairingCode,
      publicKey: body.value.publicKey,
      osVersion: body.value.osVersion,
    })
    if (!result.ok) {
      if (result.reason === "invalid_request") return json({ error: "Enrollment request is invalid." }, 400)
      if (result.reason === "rate_limited") return json({ error: "Too many pairing attempts for this challenge. Ask the owner for a new code." }, 429)
      if (result.reason === "already_paired") return json({ error: "This device is already paired." }, 409)
      return json({ error: "Pairing code is invalid or has expired." }, 401)
    }
    await recordAuditEvent({
      actor: "device-enrollment",
      category: "device",
      action: "device_enrolled",
      target: result.deviceId,
      outcome: "paired",
      detail: { pairedAt: result.pairedAt },
    }).catch(() => undefined)
    return json({
      enrolled: true,
      deviceId: result.deviceId,
      status: result.status,
      pairedAt: result.pairedAt,
      deviceToken: result.deviceToken,
      tokenExpiresAt: result.tokenExpiresAt,
    })
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}
