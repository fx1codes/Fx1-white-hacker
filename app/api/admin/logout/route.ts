import { NextRequest, NextResponse } from "next/server.js"
import { ADMIN_COOKIE, getAdminSessionToken, revokeAdminSession } from "../../../../lib/admin-session.ts"

function auditLogout() {
  console.info(JSON.stringify({
    event: "admin_auth",
    action: "logout",
    outcome: "success",
    timestamp: new Date().toISOString(),
  }))
}

export async function POST(request: NextRequest) {
  const origin = request.headers.get("origin")
  try {
    if (!origin || new URL(origin).origin !== new URL(request.url).origin) {
      return NextResponse.json({ error: "Request origin rejected." }, { status: 403 })
    }
  } catch {
    return NextResponse.json({ error: "Request origin rejected." }, { status: 403 })
  }
  try {
    revokeAdminSession(getAdminSessionToken(request))
  } catch {
    return NextResponse.json({ error: "Administrator sign-out is temporarily unavailable." }, {
      status: 503,
      headers: { "Cache-Control": "no-store" },
    })
  }
  const response = NextResponse.json({ authenticated: false })
  response.cookies.set(ADMIN_COOKIE, "", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  })
  response.headers.set("Cache-Control", "no-store")
  auditLogout()
  return response
}
