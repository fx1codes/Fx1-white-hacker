import { NextRequest, NextResponse } from "next/server.js"
import {
  configuredAdminEmail,
  getAdminSessionDetails,
  getAdminSessionToken,
  isAdminRequestAuthenticated,
  recordAuthEvent,
  revokeRememberedDeviceById,
} from "../../../../lib/admin-session.ts"
import {
  listAdminSessions,
  listAuthEvents,
  listRememberedDevices,
  revokeAdminSessionsByReference,
  revokeOtherAdminSessions,
} from "../../../../lib/admin-auth-store.ts"
import { propagateShadowcoreRevocations, recordOwnerSessionRevocation } from "../../../../lib/shadowcore-revocations.ts"
import { isTrustedRequestOrigin } from "../../../../lib/request-origin.ts"
import { requireFreshOwnerAuthorization } from "../../../../lib/api-helpers.ts"
import type { FreshAuthPurpose } from "../../../../lib/owner-fresh-auth-shared.ts"

const SESSION_REVOCATION_PURPOSES: Record<string, FreshAuthPurpose> = {
  "revoke-session": "session:revoke",
  "revoke-other-sessions": "session:revoke_others",
  "revoke-remembered-device": "session:revoke_remembered_device",
}

const noStore = { "Cache-Control": "no-store" }

async function snapshot(ownerEmail: string) {
  const nowSeconds = Math.floor(Date.now() / 1000)
  const [sessions, devices, events] = await Promise.all([
    listAdminSessions(ownerEmail, nowSeconds),
    listRememberedDevices(ownerEmail),
    listAuthEvents(25),
  ])
  return {
    sessions,
    rememberedDevices: devices.map((device) => ({
      id: device.id,
      email: device.email,
      label: device.label,
      createdAt: device.createdAt,
      lastUsedAt: device.lastUsedAt,
      expiresAt: device.expiresAt,
      revokedAt: device.revokedAt,
      userAgent: device.userAgent,
      active: device.revokedAt === null && Date.parse(device.expiresAt) > nowSeconds * 1000,
    })),
    authEvents: events,
  }
}

export async function GET(request: NextRequest) {
  if (!(await isAdminRequestAuthenticated(request))) {
    return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  }
  const ownerEmail = configuredAdminEmail()
  if (!ownerEmail) {
    return NextResponse.json({ error: "Administrator identity is not configured." }, { status: 503, headers: noStore })
  }
  const current = await getAdminSessionDetails(getAdminSessionToken(request))
  try {
    const data = await snapshot(ownerEmail)
    return NextResponse.json({ ...data, currentReference: current?.reference ?? null }, { headers: noStore })
  } catch {
    return NextResponse.json({ error: "Session records are temporarily unavailable." }, { status: 503, headers: noStore })
  }
}

export async function POST(request: NextRequest) {
  if (!isTrustedRequestOrigin(request) || !(await isAdminRequestAuthenticated(request))) {
    return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  }
  let body: Record<string, unknown>
  try {
    const raw = await request.text()
    if (raw.length > 2_048) throw new Error()
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error()
    body = parsed as Record<string, unknown>
  } catch {
    return NextResponse.json({ error: "Invalid request." }, { status: 400, headers: noStore })
  }

  const action = typeof body.action === "string" ? body.action : ""
  const nowSeconds = Math.floor(Date.now() / 1000)
  const ownerEmail = configuredAdminEmail()
  if (!ownerEmail) {
    return NextResponse.json({ error: "Administrator identity is not configured." }, { status: 503, headers: noStore })
  }
  const current = await getAdminSessionDetails(getAdminSessionToken(request))

  const freshPurpose = SESSION_REVOCATION_PURPOSES[action]
  if (freshPurpose) {
    const fresh = requireFreshOwnerAuthorization(request, { email: ownerEmail, reference: current?.reference ?? "" }, freshPurpose)
    if (!fresh.ok) {
      await recordAuthEvent({
        email: ownerEmail,
        action: "owner_authorization_denied",
        outcome: "fresh_auth_required",
        detail: { operation: freshPurpose },
      }).catch(() => undefined)
      return fresh.response
    }
  }

  try {
    if (action === "revoke-session") {
      const reference = typeof body.reference === "string" ? body.reference : ""
      if (current && reference === current.reference) {
        return NextResponse.json({ error: "Use sign out to end the current session." }, { status: 400, headers: noStore })
      }
      const revoked = await revokeAdminSessionsByReference(ownerEmail, reference, nowSeconds)
      await recordAuthEvent({ email: ownerEmail, action: "session_revoked", outcome: revoked ? "success" : "not_found", detail: { reference } })
      if (!revoked) return NextResponse.json({ error: "Session not found." }, { status: 404, headers: noStore })
      await recordOwnerSessionRevocation({ sessionReference: reference, reason: "administration_revoked", now: nowSeconds * 1000 }).catch(() => undefined)
      await propagateShadowcoreRevocations({ now: () => nowSeconds * 1000 }).catch(() => undefined)
    } else if (action === "revoke-other-sessions") {
      const references = await revokeOtherAdminSessions(ownerEmail, current?.reference ?? null, nowSeconds)
      await recordAuthEvent({ email: ownerEmail, action: "other_sessions_revoked", outcome: "success", detail: { count: references.length } })
      for (const reference of references) {
        await recordOwnerSessionRevocation({ sessionReference: reference, reason: "administration_revoked_other_sessions", now: nowSeconds * 1000 }).catch(() => undefined)
      }
      await propagateShadowcoreRevocations({ now: () => nowSeconds * 1000 }).catch(() => undefined)
    } else if (action === "revoke-remembered-device") {
      const id = typeof body.id === "string" ? body.id : ""
      const revoked = await revokeRememberedDeviceById(id)
      if (!revoked) return NextResponse.json({ error: "Remembered device not found." }, { status: 404, headers: noStore })
    } else {
      return NextResponse.json({ error: "Unsupported session action." }, { status: 400, headers: noStore })
    }
    return NextResponse.json({ ...(await snapshot(ownerEmail)), currentReference: current?.reference ?? null }, { headers: noStore })
  } catch {
    return NextResponse.json({ error: "Session records are temporarily unavailable." }, { status: 503, headers: noStore })
  }
}
