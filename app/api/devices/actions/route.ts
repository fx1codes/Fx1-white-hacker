import { NextRequest } from "next/server.js"
import { json, readJsonObject } from "../../../../lib/api-helpers.ts"
import {
  extractDeviceCredential,
  recordAuditEvent,
  respondToDeviceAction,
} from "../../../../lib/workstation-store.ts"

/**
 * Device-side confirmation of an owner-approved action. The companion shows a
 * visible prompt and calls this endpoint only after the person holding the
 * device accepts or declines.
 */
export async function POST(request: NextRequest) {
  const contentType = request.headers.get("content-type") ?? ""
  if (!contentType.toLowerCase().startsWith("application/json")) {
    return json({ error: "Content-Type must be application/json." }, 415)
  }
  const body = await readJsonObject(request, 4_096)
  if (!body.ok) return body.response
  const { deviceKey, token } = extractDeviceCredential(request)
  if (!deviceKey || !token) return json({ error: "Device credential is invalid or session expired." }, 401)

  try {
    const result = await respondToDeviceAction(deviceKey, token, body.value)
    if (!result.ok) return json({ error: result.error }, result.status ?? 400)
    await recordAuditEvent({
      actor: `device:${result.action.deviceId}`,
      category: "device",
      action: result.action.status === "executed" ? "device_action_executed" : "device_action_declined",
      target: result.action.deviceId,
      outcome: result.action.status,
      detail: {
        actionId: result.action.id,
        actionType: result.action.actionType,
        result: result.action.result,
      },
    }).catch(() => undefined)
    return json({ action: result.action })
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}
