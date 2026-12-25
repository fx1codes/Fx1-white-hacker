import { NextRequest } from "next/server.js"
import { UUID_PATTERN, isSameOrigin, json, readJsonObject, requireFreshOwnerAuthorization, requireOwner } from "../../../../lib/api-helpers.ts"
import {
  authorizeDevice,
  recordAuditEvent,
  regeneratePairingChallenge,
  renameDevice,
  revokeDevice,
} from "../../../../lib/workstation-store.ts"
import { propagateShadowcoreRevocations, recordDeviceRevocation } from "../../../../lib/shadowcore-revocations.ts"

type RouteContext = { params: Promise<{ id: string }> }

const HEART_NOTE = "SHADOWCORE HEART does not expose per-device authorization to signed service requests. This approval is recorded as a local owner decision and labelled accordingly."

export async function PATCH(request: NextRequest, context: RouteContext) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const { id } = await context.params
  if (!UUID_PATTERN.test(id)) return json({ error: "Device not found." }, 404)
  const body = await readJsonObject(request, 4_096)
  if (!body.ok) return body.response
  const action = typeof body.value.action === "string" ? body.value.action : ""

  try {
    if (action === "rename") {
      const result = await renameDevice(auth.owner.email, id, body.value.name)
      if (!result.ok) return json({ error: result.error }, result.status ?? 400)
      await recordAuditEvent({ actor: auth.owner.email, category: "device", action: "device_renamed", target: id, outcome: "success", detail: { name: result.device.name } }).catch(() => undefined)
      return json({ device: result.device })
    }
    if (action === "new-code") {
      const result = await regeneratePairingChallenge(auth.owner.email, id)
      if (!result.ok) return json({ error: result.error }, result.status ?? 400)
      await recordAuditEvent({ actor: auth.owner.email, category: "device", action: "pairing_code_issued", target: id, outcome: "success" }).catch(() => undefined)
      return json({ pairingCode: result.pairingCode, challengeExpiresAt: result.challengeExpiresAt })
    }
    if (action === "authorize") {
      const fresh = requireFreshOwnerAuthorization(request, auth.owner, "device:authorize")
      if (!fresh.ok) {
        await recordAuditEvent({
          actor: auth.owner.email,
          category: "owner",
          action: "owner_authorization_denied",
          target: id,
          outcome: "fresh_auth_required",
          detail: { operation: "device:authorize" },
        }).catch(() => undefined)
        return fresh.response
      }
      const result = await authorizeDevice(auth.owner.email, id, body.value.permissionProfile)
      if (!result.ok) return json({ error: result.error }, result.status ?? 400)
      await recordAuditEvent({
        actor: auth.owner.email,
        category: "device",
        action: "device_authorized",
        target: id,
        outcome: "owner_local_approval",
        detail: { permissionProfile: result.device.permissionProfile, heartAuthorization: "not_available" },
      }).catch(() => undefined)
      return json({ device: result.device, heart: { authorization: "not_available", note: HEART_NOTE } })
    }
    if (action === "revoke") {
      const fresh = requireFreshOwnerAuthorization(request, auth.owner, "device:revoke")
      if (!fresh.ok) {
        await recordAuditEvent({
          actor: auth.owner.email,
          category: "owner",
          action: "owner_authorization_denied",
          target: id,
          outcome: "fresh_auth_required",
          detail: { operation: "device:revoke" },
        }).catch(() => undefined)
        return fresh.response
      }
      const result = await revokeDevice(auth.owner.email, id)
      if (!result.ok) return json({ error: result.error }, result.status ?? 400)
      await recordAuditEvent({ actor: auth.owner.email, category: "device", action: "device_revoked", target: id, outcome: "success" }).catch(() => undefined)
      await recordDeviceRevocation({ deviceId: id, reason: "owner_revoked_device" }).catch(() => undefined)
      await propagateShadowcoreRevocations().catch(() => undefined)
      return json({ device: result.device })
    }
    return json({ error: "Unsupported device action." }, 400)
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}
