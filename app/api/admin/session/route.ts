import { NextRequest, NextResponse } from "next/server.js"
import {
  ADMIN_COOKIE,
  ADMIN_SESSION_SECONDS,
  adminSessionNeedsExtension,
  getAdminSessionDetails,
  rollAdminSession,
} from "../../../../lib/admin-session.ts"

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

export async function GET(request: NextRequest) {
  const token = request.cookies.get(ADMIN_COOKIE)?.value
  const session = await getAdminSessionDetails(token)
  if (!session) {
    return NextResponse.json({ authenticated: false }, { headers: noStore })
  }

  let expiresAt = session.expiresAt
  const rolled = adminSessionNeedsExtension(session.expiresAt) ? await rollAdminSession(token) : null
  if (rolled) expiresAt = rolled.expiresAt

  const response = NextResponse.json({
    authenticated: true,
    email: session.email,
    role: "admin",
    identityKind: "owner",
    primaryAdministrator: true,
    administrator: true,
    sessionReference: session.reference,
    expiresAt: new Date(expiresAt * 1000).toISOString(),
    rememberedDevice: session.deviceId !== null,
  }, { headers: noStore })
  if (rolled) response.cookies.set(ADMIN_COOKIE, rolled.token, cookieOptions(ADMIN_SESSION_SECONDS))
  return response
}
