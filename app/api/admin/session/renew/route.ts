import { NextRequest, NextResponse } from "next/server.js"
import {
  ADMIN_COOKIE,
  ADMIN_SESSION_SECONDS,
  REMEMBERED_DEVICE_COOKIE,
  REMEMBERED_DEVICE_SECONDS,
  adminSessionNeedsExtension,
  getAdminSessionDetails,
  getAdminSessionToken,
  getRememberedDeviceToken,
  isAdminAuthConfigured,
  recordAuthEvent,
  renewAdminSessionFromRememberedDevice,
  rollAdminSession,
} from "../../../../../lib/admin-session.ts"

const noStore = { "Cache-Control": "no-store" }

function cookieOptions(maxAge: number) {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict" as const,
    path: "/",
    maxAge,
  }
}

export async function POST(request: NextRequest) {
  const origin = request.headers.get("origin")
  const sameOrigin = (() => {
    if (!origin) return false
    try { return new URL(origin).origin === new URL(request.url).origin } catch { return false }
  })()
  if (!sameOrigin) {
    return NextResponse.json({ authenticated: false, error: "Request origin rejected." }, { status: 403, headers: noStore })
  }
  if (!(await isAdminAuthConfigured())) {
    return NextResponse.json({ authenticated: false, error: "Administrator sign-in is not configured on this server." }, { status: 503, headers: noStore })
  }

  const session = await getAdminSessionDetails(getAdminSessionToken(request))
  if (session) {
    if (!adminSessionNeedsExtension(session.expiresAt)) {
      return NextResponse.json({ authenticated: true, renewed: false }, { headers: noStore })
    }
    const rolled = await rollAdminSession(getAdminSessionToken(request))
    if (!rolled) {
      return NextResponse.json({ authenticated: true, renewed: false }, { headers: noStore })
    }
    const response = NextResponse.json({
      authenticated: true,
      renewed: true,
      email: rolled.email,
      expiresAt: new Date(rolled.expiresAt * 1000).toISOString(),
    }, { headers: noStore })
    response.cookies.set(ADMIN_COOKIE, rolled.token, cookieOptions(ADMIN_SESSION_SECONDS))
    return response
  }

  const deviceToken = getRememberedDeviceToken(request)
  if (!deviceToken) {
    return NextResponse.json({ authenticated: false, renewed: false }, { status: 401, headers: noStore })
  }

  const renewed = await renewAdminSessionFromRememberedDevice(deviceToken, {
    userAgent: request.headers.get("user-agent"),
  })
  if (!renewed) {
    await recordAuthEvent({ email: null, action: "session_renewed", outcome: "rejected" }).catch(() => undefined)
    const response = NextResponse.json({ authenticated: false, renewed: false }, { status: 401, headers: noStore })
    response.cookies.set(REMEMBERED_DEVICE_COOKIE, "", cookieOptions(0))
    return response
  }

  const response = NextResponse.json({
    authenticated: true,
    renewed: true,
    email: renewed.email,
    expiresAt: new Date(renewed.sessionExpiresAt * 1000).toISOString(),
  }, { headers: noStore })
  response.cookies.set(ADMIN_COOKIE, renewed.sessionToken, cookieOptions(ADMIN_SESSION_SECONDS))
  response.cookies.set(REMEMBERED_DEVICE_COOKIE, renewed.deviceToken, cookieOptions(REMEMBERED_DEVICE_SECONDS))
  return response
}
