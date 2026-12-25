import { NextRequest } from "next/server.js"
import { UUID_PATTERN, isSameOrigin, json, readJsonObject, requireFreshOwnerAuthorization, requireOwner } from "../../../../../lib/api-helpers.ts"
import {
  createDeviceAction,
  listDeviceActions,
  recordAuditEvent,
} from "../../../../../lib/workstation-store.ts"

type RouteContext = { params: Promise<{ id: string }> }

export async function GET(request: NextRequest, context: RouteContext) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const { id } = await context.params
  if (!UUID_PATTERN.test(id)) return json({ error: "Device not found." }, 404)
  try {
    const actions = await listDeviceActions(auth.owner.email, id, 20)
    return json({ actions })
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}

export async function POST(request: NextRequest, context: RouteContext) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const { id } = await context.params
  if (!UUID_PATTERN.test(id)) return json({ error: "Device not found." }, 404)
  const body = await readJsonObject(request, 4_096)
  if (!body.ok) return body.response
  const fresh = requireFreshOwnerAuthorization(request, auth.owner, "device:action_queue")
  if (!fresh.ok) {
    await recordAuditEvent({
      actor: auth.owner.email,
      category: "owner",
      action: "owner_authorization_denied",
      target: id,
      outcome: "fresh_auth_required",
      detail: { operation: "device:action_queue" },
    }).catch(() => undefined)
    return fresh.response
  }
  try {
    const result = await createDeviceAction(auth.owner.email, id, body.value)
    if (!result.ok) return json({ error: result.error }, result.status ?? 400)
    await recordAuditEvent({
      actor: auth.owner.email,
      category: "device",
      action: "device_action_queued",
      target: id,
      outcome: "owner_confirmed",
      detail: {
        actionId: result.action.id,
        actionType: result.action.actionType,
        expiresAt: result.action.expiresAt,
      },
    }).catch(() => undefined)
    return json({ action: result.action }, 201)
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}
