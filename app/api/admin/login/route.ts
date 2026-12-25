import { NextRequest, NextResponse } from "next/server.js"
import {
  ADMIN_COOKIE,
  ADMIN_SESSION_SECONDS,
  configuredAdminEmail,
  REMEMBERED_DEVICE_COOKIE,
  REMEMBERED_DEVICE_SECONDS,
  authenticateAdmin,
  checkAdminLoginThrottle,
  clearAdminLoginThrottle,
  createAdminSession,
  createRememberedDevice,
  isAdminAuthConfigured,
  recordAuthEvent,
  type AdminSessionOptions,
} from "../../../../lib/admin-session.ts"
import { describeUserAgent } from "../../../../lib/user-agent-label.ts"
import { isTrustedRequestOrigin, originDiagnostic } from "../../../../lib/request-origin.ts"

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

function cookieOptions(maxAge: number) {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict" as const,
    path: "/",
    maxAge,
  }
}

async function record(email: string | null, action: string, outcome: string, detail?: Record<string, unknown>) {
  try {
    await recordAuthEvent({ email, action, outcome, detail })
  } catch {
    // Authentication audit is best-effort; console audit below remains authoritative for transport logs.
  }
}

export async function POST(request: NextRequest) {
  const userAgent = request.headers.get("user-agent")
  if (!isTrustedRequestOrigin(request)) {
    console.info(JSON.stringify({
      event: "admin_auth_origin",
      action: "login",
      outcome: "rejected",
      timestamp: new Date().toISOString(),
      ...originDiagnostic(request),
    }))
    auditLogin("rejected")
    await record(null, "login", "origin_rejected")
    return jsonResponse({ error: "Request origin rejected." }, 403)
  }
  if (!(await isAdminAuthConfigured())) {
    auditLogin("unavailable")
    await record(null, "login", "unavailable")
    return jsonResponse({ error: "Administrator sign-in is not configured on this server." }, 503)
  }

  try {
    if (!(await checkAdminLoginThrottle())) {
      auditLogin("rate_limited")
      await record(configuredAdminEmail(), "login", "rate_limited")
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

  const record_ = typeof body === "object" && body !== null ? body as Record<string, unknown> : {}
  const email = typeof record_.email === "string" ? record_.email : ""
  const password = typeof record_.password === "string" ? record_.password : ""
  const rememberDevice = record_.rememberDevice === true
  if (email.length > 254 || password.length > 256 || !authenticateAdmin(email, password)) {
    auditLogin("rejected")
    await record(email.slice(0, 254) || null, "login", "rejected")
    return jsonResponse({ error: "Email or password is incorrect." }, 401)
  }

  const ownerEmail = configuredAdminEmail()
  if (!ownerEmail) {
    auditLogin("unavailable")
    return jsonResponse({ error: "Administrator sign-in is not configured on this server." }, 503)
  }

  let session: string
  let remembered: { id: string; token: string } | null = null
  try {
    await clearAdminLoginThrottle()
    let sessionOptions: AdminSessionOptions = { userAgent }
    if (rememberDevice) {
      remembered = await createRememberedDevice({
        email: ownerEmail,
        label: describeUserAgent(userAgent),
        userAgent,
      })
      sessionOptions = { userAgent, deviceId: remembered.id }
    }
    session = await createAdminSession(ownerEmail, Date.now(), sessionOptions)
  } catch {
    auditLogin("unavailable")
    return jsonResponse({ error: "Administrator sign-in is temporarily unavailable." }, 503)
  }

  const response = NextResponse.json({
    authenticated: true,
    email: ownerEmail,
    role: "admin",
    rememberedDevice: remembered !== null,
  })
  response.cookies.set(ADMIN_COOKIE, session, cookieOptions(ADMIN_SESSION_SECONDS))
  if (remembered) response.cookies.set(REMEMBERED_DEVICE_COOKIE, remembered.token, cookieOptions(REMEMBERED_DEVICE_SECONDS))
  response.headers.set("Cache-Control", "no-store")
  auditLogin("success")
  await record(email.trim().toLowerCase(), "login", "success", { rememberedDevice: remembered !== null })
  return response
}
