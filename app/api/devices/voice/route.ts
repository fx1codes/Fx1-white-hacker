import { NextRequest } from "next/server.js"
import { json, readJsonObject } from "../../../../lib/api-helpers.ts"
import { extractDeviceCredential, recordDeviceVoiceTranscript } from "../../../../lib/workstation-store.ts"

/**
 * Optional device-to-workstation voice transcript delivery. Audio is handled by
 * the phone's browser speech service, not WHITE HACKER; only the transcript
 * text the person explicitly chooses to send is recorded in the owner's device
 * audit history.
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
    const result = await recordDeviceVoiceTranscript(deviceKey, token, body.value)
    if (!result.ok) {
      if (result.reason === "invalid_request") return json({ error: "Transcript is invalid." }, 400)
      if (result.reason === "invalid_or_expired_credential") {
        return json({ error: "Device credential is invalid or session expired." }, 401)
      }
      return json({ error: "Only an authorized standard device may send voice input." }, 403)
    }
    return json({ received: true })
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}
