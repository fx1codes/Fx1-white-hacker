import { NextRequest, NextResponse } from "next/server.js"
import {
  ADMIN_EMAIL,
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

const noStore = { "Cache-Control": "no-store" }

function sameOrigin(request: NextRequest): boolean {
  const origin = request.headers.get("origin")
  if (!origin) return request.headers.get("sec-fetch-site") === "same-origin"
  try { return new URL(origin).origin === request.nextUrl.origin } catch { return false }
}

async function snapshot() {
  const nowSeconds = Math.floor(Date.now() / 1000)
  const [sessions, devices, events] = await Promise.all([
    listAdminSessions(ADMIN_EMAIL, nowSeconds),
    listRememberedDevices(ADMIN_EMAIL),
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
  const current = await getAdminSessionDetails(getAdminSessionToken(request))
  try {
    const data = await snapshot()
    return NextResponse.json({ ...data, currentReference: current?.reference ?? null }, { headers: noStore })
  } catch {
    return NextResponse.json({ error: "Session records are temporarily unavailable." }, { status: 503, headers: noStore })
  }
}

export async function POST(request: NextRequest) {
  if (!sameOrigin(request) || !(await isAdminRequestAuthenticated(request))) {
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
  const current = await getAdminSessionDetails(getAdminSessionToken(request))

  try {
    if (action === "revoke-session") {
      const reference = typeof body.reference === "string" ? body.reference : ""
      if (current && reference === current.reference) {
        return NextResponse.json({ error: "Use sign out to end the current session." }, { status: 400, headers: noStore })
      }
      const revoked = await revokeAdminSessionsByReference(ADMIN_EMAIL, reference, nowSeconds)
      await recordAuthEvent({ email: ADMIN_EMAIL, action: "session_revoked", outcome: revoked ? "success" : "not_found", detail: { reference } })
      if (!revoked) return NextResponse.json({ error: "Session not found." }, { status: 404, headers: noStore })
    } else if (action === "revoke-other-sessions") {
      const count = await revokeOtherAdminSessions(ADMIN_EMAIL, current?.reference ?? null, nowSeconds)
      await recordAuthEvent({ email: ADMIN_EMAIL, action: "other_sessions_revoked", outcome: "success", detail: { count } })
    } else if (action === "revoke-remembered-device") {
      const id = typeof body.id === "string" ? body.id : ""
      const revoked = await revokeRememberedDeviceById(id)
      if (!revoked) return NextResponse.json({ error: "Remembered device not found." }, { status: 404, headers: noStore })
    } else {
      return NextResponse.json({ error: "Unsupported session action." }, { status: 400, headers: noStore })
    }
    return NextResponse.json({ ...(await snapshot()), currentReference: current?.reference ?? null }, { headers: noStore })
  } catch {
    return NextResponse.json({ error: "Session records are temporarily unavailable." }, { status: 503, headers: noStore })
  }
}
