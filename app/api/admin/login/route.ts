import { NextRequest, NextResponse } from "next/server.js"
import { ADMIN_COOKIE, ADMIN_SESSION_SECONDS, authenticateAdmin, checkAdminLoginThrottle, clearAdminLoginThrottle, createAdminSession, isAdminAuthConfigured } from "../../../../lib/admin-session.ts"

function auditLogin(outcome: "success" | "rejected" | "rate_limited" | "unavailable") {
  console.info(JSON.stringify({
    event: "admin_auth",
    action: "login",
    outcome,
    timestamp: new Date().toISOString(),
  }))
}

function jsonResponse(body: object, status: number) {
  return NextResponse.json(body, { status, headers: { "Cache-Control": "no-store" } })
}

function sameOrigin(request: NextRequest) {
  const origin = request.headers.get("origin")
  if (!origin) return false
  try { return new URL(origin).origin === new URL(request.url).origin } catch { return false }
}

export async function POST(request: NextRequest) {
  if (!sameOrigin(request)) {
    auditLogin("rejected")
    return jsonResponse({ error: "Request origin rejected." }, 403)
  }
  if (!isAdminAuthConfigured()) {
    auditLogin("unavailable")
    return jsonResponse({ error: "Administrator sign-in is not configured on this server." }, 503)
  }

  try {
    if (!checkAdminLoginThrottle()) {
      auditLogin("rate_limited")
      return jsonResponse({ error: "Too many login attempts. Try again in one minute." }, 429)
    }
  } catch {
    auditLogin("unavailable")
    return jsonResponse({ error: "Administrator sign-in is temporarily unavailable." }, 503)
  }

  let body: unknown
  try {
    const raw = await request.text()
    if (raw.length > 2_048) {
      auditLogin("rejected")
      return jsonResponse({ error: "Request too large." }, 413)
    }
    body = JSON.parse(raw)
  } catch {
    auditLogin("rejected")
    return jsonResponse({ error: "Invalid login request." }, 400)
  }

  const email = typeof body === "object" && body !== null && "email" in body && typeof body.email === "string" ? body.email : ""
  const password = typeof body === "object" && body !== null && "password" in body && typeof body.password === "string" ? body.password : ""
  if (email.length > 254 || password.length > 256 || !authenticateAdmin(email, password)) {
    auditLogin("rejected")
    return jsonResponse({ error: "Email or password is incorrect." }, 401)
  }

  let session: string
  try {
    clearAdminLoginThrottle()
    session = createAdminSession(email)
  } catch {
    auditLogin("unavailable")
    return jsonResponse({ error: "Administrator sign-in is temporarily unavailable." }, 503)
  }
  const response = NextResponse.json({ authenticated: true, email: email.trim().toLowerCase(), role: "admin" })
  response.cookies.set(ADMIN_COOKIE, session, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: ADMIN_SESSION_SECONDS,
  })
  response.headers.set("Cache-Control", "no-store")
  auditLogin("success")
  return response
}
