import { NextRequest } from "next/server.js"
import { isSameOrigin, json, readJsonObject, requireOwner } from "../../../lib/api-helpers.ts"
import { createDevice, listDevices, recordAuditEvent } from "../../../lib/workstation-store.ts"
import { deriveConnectionState } from "../../../lib/device-contract.ts"

function summarize(devices: Awaited<ReturnType<typeof listDevices>>) {
  return {
    total: devices.length,
    awaitingPairing: devices.filter((device) => device.status === "awaiting_pairing").length,
    paired: devices.filter((device) => device.status === "paired").length,
    authorized: devices.filter((device) => device.status === "authorized").length,
    revoked: devices.filter((device) => device.status === "revoked").length,
    online: devices.filter((device) => deriveConnectionState(device) === "online").length,
  }
}

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  try {
    const devices = await listDevices(auth.owner.email)
    return json({ devices, summary: summarize(devices) })
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}

export async function POST(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const body = await readJsonObject(request, 4_096)
  if (!body.ok) return body.response
  try {
    const created = await createDevice(auth.owner.email, body.value)
    if (!created.ok) return json({ error: created.error }, 400)
    await recordAuditEvent({
      actor: auth.owner.email,
      category: "device",
      action: "device_registered",
      target: created.device.id,
      outcome: "awaiting_pairing",
      detail: { name: created.device.name, platform: created.device.platform, platformDetail: created.device.platformDetail },
    }).catch(() => undefined)
    return json({
      device: created.device,
      pairingCode: created.pairingCode,
      challengeExpiresAt: created.challengeExpiresAt,
    }, 201)
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}
