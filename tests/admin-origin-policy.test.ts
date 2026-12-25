import test from "node:test"
import assert from "node:assert/strict"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { POST as loginPost } from "../app/api/admin/login/route.ts"
import { POST as logoutPost } from "../app/api/admin/logout/route.ts"
import { POST as renewPost } from "../app/api/admin/session/renew/route.ts"
import { POST as sessionsPost } from "../app/api/admin/sessions/route.ts"
import { POST as reviewLearningRecord } from "../app/api/learning/[recordId]/route.ts"
import {
  ADMIN_COOKIE,
  ADMIN_SESSION_SECONDS,
  REMEMBERED_DEVICE_COOKIE,
  clearAdminLoginThrottle,
  createAdminSession,
  getAdminSessionDetails,
  hashAdminPassword,
  verifyAdminSession,
} from "../lib/admin-session.ts"
import { issueOwnerFreshAuthGrant } from "../lib/owner-fresh-auth.ts"
import { OWNER_REAUTH_HEADER } from "../lib/owner-fresh-auth-shared.ts"

const CANONICAL = "https://fx1-white-hacker.vercel.app"
const APPROVED = "https://owner.fx1.example"
const DEPLOYMENT = "https://fx1-white-hacker-dq10itcj1-fx1faucet-gmailcoms-projects.vercel.app"
const ADMIN_EMAIL = "owner@fx1.example"
const ADMIN_PASSWORD = "a-very-long-production-test-password"
const INTERNAL_LOGIN_URL = "http://localhost:3000/api/admin/login"
const INTERNAL_RENEW_URL = "http://localhost:3000/api/admin/session/renew"
const INTERNAL_LOGOUT_URL = "http://localhost:3000/api/admin/logout"
const INTERNAL_SESSIONS_URL = "http://localhost:3000/api/admin/sessions"
const INTERNAL_LEARNING_URL = "http://localhost:3000/api/learning/record-1"

process.env.FX1_ADMIN_EMAIL = ADMIN_EMAIL
process.env.FX1_ADMIN_PASSWORD_HASH = hashAdminPassword(ADMIN_PASSWORD)
delete process.env.FX1_ADMIN_PASSWORD
process.env.FX1_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"

const ORIGIN_ENV_KEYS = [
  "NODE_ENV",
  "FX1_APP_ORIGIN",
  "FX1_APPROVED_ORIGINS",
  "VERCEL_PROJECT_PRODUCTION_URL",
  "VERCEL_BRANCH_URL",
  "VERCEL_URL",
] as const

type OriginEnvKey = (typeof ORIGIN_ENV_KEYS)[number]

async function withOriginEnv(overrides: Partial<Record<OriginEnvKey, string | undefined>>, run: () => Promise<void>) {
  const previous = new Map<OriginEnvKey, string | undefined>()
  for (const key of ORIGIN_ENV_KEYS) {
    previous.set(key, process.env[key])
    const value = overrides[key]
    if (value === undefined) Reflect.deleteProperty(process.env, key)
    else Reflect.set(process.env, key, value)
  }
  try {
    await run()
  } finally {
    for (const key of ORIGIN_ENV_KEYS) {
      const value = previous.get(key)
      if (value === undefined) Reflect.deleteProperty(process.env, key)
      else Reflect.set(process.env, key, value)
    }
  }
}

const EXPLICIT_PRODUCTION_ENV: Partial<Record<OriginEnvKey, string | undefined>> = {
  NODE_ENV: "production",
  FX1_APP_ORIGIN: CANONICAL,
  FX1_APPROVED_ORIGINS: APPROVED,
  VERCEL_PROJECT_PRODUCTION_URL: undefined,
  VERCEL_BRANCH_URL: undefined,
  VERCEL_URL: undefined,
}

function loginRequest(
  origin: string | null,
  overrides: { url?: string; headers?: Record<string, string>; password?: string; email?: string } = {},
) {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    ...(overrides.headers ?? {}),
  }
  if (origin !== null) headers.origin = origin
  return new NextRequest(overrides.url ?? INTERNAL_LOGIN_URL, {
    method: "POST",
    headers,
    body: JSON.stringify({
      email: overrides.email ?? ADMIN_EMAIL,
      password: overrides.password ?? ADMIN_PASSWORD,
      rememberDevice: true,
    }),
  })
}

function findCookie(response: Response, name: string): string | undefined {
  return response.headers.getSetCookie().find((value) => value.startsWith(`${name}=`))
}

function cookieToken(setCookie: string): string {
  return setCookie.split(";")[0].slice(setCookie.indexOf("=") + 1)
}

function assertSecureCookie(setCookie: string, maxAge: number) {
  assert.match(setCookie, /HttpOnly/i)
  assert.match(setCookie, /Secure/i)
  assert.match(setCookie, /SameSite=Strict/i)
  assert.match(setCookie, /Path=\//i)
  assert.match(setCookie, new RegExp(`Max-Age=${maxAge}`))
}

test("production login accepts the canonical origin even when request.url is an internal proxy URL", async () => {
  await clearAdminLoginThrottle()
  await withOriginEnv(EXPLICIT_PRODUCTION_ENV, async () => {
    const response = await loginPost(loginRequest(CANONICAL, {
      headers: { "x-forwarded-host": "fx1-white-hacker.vercel.app", "x-forwarded-proto": "https" },
    }))
    assert.equal(response.status, 200)
    const body = await response.json() as { authenticated: boolean; email: string; role: string }
    assert.equal(body.authenticated, true)
    assert.equal(body.email, ADMIN_EMAIL)
    assert.equal(body.role, "admin")
    assert.equal(response.headers.get("cache-control"), "no-store")

    const sessionCookie = findCookie(response, ADMIN_COOKIE)
    assert.ok(sessionCookie, "session cookie is issued")
    assertSecureCookie(sessionCookie, ADMIN_SESSION_SECONDS)
    assert.equal(await verifyAdminSession(cookieToken(sessionCookie)), true)

    const deviceCookie = findCookie(response, REMEMBERED_DEVICE_COOKIE)
    assert.ok(deviceCookie, "remembered device cookie is issued")
    assertSecureCookie(deviceCookie, 60 * 60 * 24 * 30)
  })
})

test("production login trusts the Vercel production and deployment domains without explicit canonical configuration", async () => {
  await clearAdminLoginThrottle()
  await withOriginEnv({
    NODE_ENV: "production",
    VERCEL_PROJECT_PRODUCTION_URL: "fx1-white-hacker.vercel.app",
    VERCEL_URL: "fx1-white-hacker-dq10itcj1-fx1faucet-gmailcoms-projects.vercel.app",
  }, async () => {
    const canonical = await loginPost(loginRequest(CANONICAL))
    assert.equal(canonical.status, 200)
    await clearAdminLoginThrottle()
    const deployment = await loginPost(loginRequest(DEPLOYMENT))
    assert.equal(deployment.status, 200)
  })
})

const V0_PREVIEW_ORIGIN = "https://white-hacker-shadowcore-unified-ai-workstation-3d7fc321984b3705.v0.build"
const PREVIEW_PROXY_HEADERS = {
  host: "sb-4g30mbq09dqj.vercel.run",
  "x-forwarded-host": "sb-4g30mbq09dqj.vercel.run",
  "x-forwarded-proto": "https",
}

test("development login accepts the proxied v0 preview origin with browser same-origin metadata", async () => {
  await clearAdminLoginThrottle()
  await withOriginEnv({
    NODE_ENV: "development",
    FX1_APP_ORIGIN: undefined,
    FX1_APPROVED_ORIGINS: undefined,
    VERCEL_PROJECT_PRODUCTION_URL: undefined,
    VERCEL_BRANCH_URL: undefined,
    VERCEL_URL: undefined,
  }, async () => {
    const previewLogin = await loginPost(loginRequest(V0_PREVIEW_ORIGIN, {
      url: "https://localhost:3000/api/admin/login",
      headers: {
        ...PREVIEW_PROXY_HEADERS,
        "sec-fetch-site": "same-origin",
        referer: `${V0_PREVIEW_ORIGIN}/admin-login?next=%2F`,
      },
    }))
    assert.equal(previewLogin.status, 200)
    const body = await previewLogin.json() as { authenticated: boolean; email: string; role: string }
    assert.equal(body.authenticated, true)
    assert.equal(body.role, "admin")
    const sessionCookie = findCookie(previewLogin, ADMIN_COOKIE)
    assert.ok(sessionCookie, "session cookie is issued")
    assert.equal(await verifyAdminSession(cookieToken(sessionCookie)), true)

    await clearAdminLoginThrottle()
    const rejectedHeaderSets: Record<string, string>[] = [
      {},
      { "sec-fetch-site": "cross-site" },
      { "sec-fetch-site": "same-site" },
      { "sec-fetch-site": "none" },
      { "sec-fetch-site": "same-origin", referer: "https://attacker.example/admin-login" },
    ]
    for (const headers of rejectedHeaderSets) {
      const rejected = await loginPost(loginRequest(V0_PREVIEW_ORIGIN, {
        url: "https://localhost:3000/api/admin/login",
        headers: { ...PREVIEW_PROXY_HEADERS, ...headers },
      }))
      assert.equal(rejected.status, 403, JSON.stringify(headers))
      assert.deepEqual(await rejected.json(), { error: "Request origin rejected." })
      assert.equal(findCookie(rejected, ADMIN_COOKIE), undefined)
    }

    await clearAdminLoginThrottle()
    const attackerPreview = await loginPost(loginRequest("https://attacker.example", {
      url: "https://localhost:3000/api/admin/login",
      headers: { ...PREVIEW_PROXY_HEADERS, "sec-fetch-site": "cross-site" },
    }))
    assert.equal(attackerPreview.status, 403)
  })
})

test("production login never accepts the v0 preview origin even with same-origin fetch metadata", async () => {
  await clearAdminLoginThrottle()
  await withOriginEnv(EXPLICIT_PRODUCTION_ENV, async () => {
    const rejected = await loginPost(loginRequest(V0_PREVIEW_ORIGIN, {
      url: "https://localhost:3000/api/admin/login",
      headers: {
        ...PREVIEW_PROXY_HEADERS,
        "sec-fetch-site": "same-origin",
        referer: `${V0_PREVIEW_ORIGIN}/admin-login?next=%2F`,
      },
    }))
    assert.equal(rejected.status, 403)
    assert.equal(findCookie(rejected, ADMIN_COOKIE), undefined)
  })
})

test("approved origins are accepted while insecure, wildcard and lookalike origins are rejected", async () => {
  await clearAdminLoginThrottle()
  await withOriginEnv({
    ...EXPLICIT_PRODUCTION_ENV,
    FX1_APPROVED_ORIGINS: "https://owner.fx1.example, http://owner.fx1.example, https://*.fx1.example, https://path.fx1.example/evil, https://user:pass@creds.example, null",
  }, async () => {
    const approved = await loginPost(loginRequest(APPROVED))
    assert.equal(approved.status, 200)

    for (const origin of [
      "http://owner.fx1.example",
      "https://other.fx1.example",
      "https://path.fx1.example",
      "https://creds.example",
      "https://fx1-white-hacker.vercel.app.attacker.example",
      "https://attacker-fx1-white-hacker.vercel.app",
      "https://fx1-white-hacker.vercel.app:444",
      "http://fx1-white-hacker.vercel.app",
      "https://attacker.example",
    ]) {
      const response = await loginPost(loginRequest(origin))
      assert.equal(response.status, 403, origin)
      assert.deepEqual(await response.json(), { error: "Request origin rejected." })
      assert.equal(findCookie(response, ADMIN_COOKIE), undefined, `${origin} must not create a session`)
    }
  })
})

test("missing, null and malformed origins are rejected for login, renewal and logout", async () => {
  await clearAdminLoginThrottle()
  await withOriginEnv(EXPLICIT_PRODUCTION_ENV, async () => {
    for (const origin of [null, "null", "NULL", "*", "", `${CANONICAL}/extra`, "not a url"]) {
      const response = await loginPost(loginRequest(origin, { headers: { "sec-fetch-site": "same-origin" } }))
      assert.equal(response.status, 403, String(origin))
      assert.equal(findCookie(response, ADMIN_COOKIE), undefined)
    }

    const token = await createAdminSession(ADMIN_EMAIL)
    const renewMissing = await renewPost(new NextRequest(INTERNAL_RENEW_URL, {
      method: "POST",
      headers: { cookie: `${ADMIN_COOKIE}=${token}`, "sec-fetch-site": "same-origin" },
    }))
    assert.equal(renewMissing.status, 403)

    const renewNull = await renewPost(new NextRequest(INTERNAL_RENEW_URL, {
      method: "POST",
      headers: { origin: "null", cookie: `${ADMIN_COOKIE}=${token}` },
    }))
    assert.equal(renewNull.status, 403)

    const logoutMissing = await logoutPost(new NextRequest(INTERNAL_LOGOUT_URL, {
      method: "POST",
      headers: { cookie: `${ADMIN_COOKIE}=${token}`, "sec-fetch-site": "same-origin" },
    }))
    assert.equal(logoutMissing.status, 403)
    assert.equal(await verifyAdminSession(token), true, "rejected logout must not revoke the session")
  })
})

test("spoofed Vercel forwarding headers cannot authorize an attacker origin", async () => {
  await clearAdminLoginThrottle()
  await withOriginEnv({ ...EXPLICIT_PRODUCTION_ENV, FX1_APPROVED_ORIGINS: undefined }, async () => {
    const spoofed = await loginPost(loginRequest("https://attacker.example", {
      url: `${CANONICAL}/api/admin/login`,
      headers: {
        host: "fx1-white-hacker.vercel.app",
        "x-forwarded-host": "fx1-white-hacker.vercel.app",
        "x-forwarded-proto": "https",
        "sec-fetch-site": "same-origin",
      },
    }))
    assert.equal(spoofed.status, 403)
    assert.equal(findCookie(spoofed, ADMIN_COOKIE), undefined)

    const spoofedForwarded = await loginPost(loginRequest("https://attacker.example", {
      url: "https://attacker.example/api/admin/login",
      headers: { "x-forwarded-host": "fx1-white-hacker.vercel.app", "x-forwarded-proto": "https" },
    }))
    assert.equal(spoofedForwarded.status, 403)

    const missingOrigin = await loginPost(loginRequest(null, {
      url: `${CANONICAL}/api/admin/login`,
      headers: {
        host: "fx1-white-hacker.vercel.app",
        "x-forwarded-host": "fx1-white-hacker.vercel.app",
        "x-forwarded-proto": "https",
        "sec-fetch-site": "same-origin",
      },
    }))
    assert.equal(missingOrigin.status, 403)
  })
})

test("origin acceptance never bypasses credential verification", async () => {
  await clearAdminLoginThrottle()
  await withOriginEnv(EXPLICIT_PRODUCTION_ENV, async () => {
    const wrongPassword = await loginPost(loginRequest(CANONICAL, { password: "wrong-password-value" }))
    assert.equal(wrongPassword.status, 401)
    assert.equal(findCookie(wrongPassword, ADMIN_COOKIE), undefined)

    const wrongEmail = await loginPost(loginRequest(CANONICAL, { email: "not-the-owner@fx1.example" }))
    assert.equal(wrongEmail.status, 401)

    const success = await loginPost(loginRequest(CANONICAL))
    assert.equal(success.status, 200)
    assert.ok(findCookie(success, ADMIN_COOKIE))
  })
})

test("session renewal, logout and session administration enforce the same trusted origin policy", async () => {
  await withOriginEnv(EXPLICIT_PRODUCTION_ENV, async () => {
    const nearExpiryStart = Date.now() - (ADMIN_SESSION_SECONDS - 10) * 1000
    const token = await createAdminSession(ADMIN_EMAIL, nearExpiryStart)

    const attackerRenew = await renewPost(new NextRequest(INTERNAL_RENEW_URL, {
      method: "POST",
      headers: { origin: "https://attacker.example", cookie: `${ADMIN_COOKIE}=${token}` },
    }))
    assert.equal(attackerRenew.status, 403)

    const renewed = await renewPost(new NextRequest(INTERNAL_RENEW_URL, {
      method: "POST",
      headers: { origin: CANONICAL, cookie: `${ADMIN_COOKIE}=${token}` },
    }))
    assert.equal(renewed.status, 200)
    const renewedBody = await renewed.json() as { authenticated: boolean; renewed: boolean }
    assert.equal(renewedBody.authenticated, true)
    assert.equal(renewedBody.renewed, true)
    const renewedCookie = findCookie(renewed, ADMIN_COOKIE)
    assert.ok(renewedCookie)
    assertSecureCookie(renewedCookie, ADMIN_SESSION_SECONDS)
    const rolledToken = cookieToken(renewedCookie)

    const attackerLogout = await logoutPost(new NextRequest(INTERNAL_LOGOUT_URL, {
      method: "POST",
      headers: { origin: "https://attacker.example", cookie: `${ADMIN_COOKIE}=${rolledToken}` },
    }))
    assert.equal(attackerLogout.status, 403)
    assert.equal(await verifyAdminSession(rolledToken), true)

    const sessionsRejected = await sessionsPost(new NextRequest(INTERNAL_SESSIONS_URL, {
      method: "POST",
      headers: { origin: "https://attacker.example", cookie: `${ADMIN_COOKIE}=${rolledToken}`, "content-type": "application/json" },
      body: JSON.stringify({ action: "revoke-other-sessions" }),
    }))
    assert.equal(sessionsRejected.status, 401)

    // Session revocation is a sensitive owner operation: it now requires a fresh
    // authorization grant bound to the verified session reference and purpose.
    const sessionsWithoutFreshAuth = await sessionsPost(new NextRequest(INTERNAL_SESSIONS_URL, {
      method: "POST",
      headers: { origin: CANONICAL, cookie: `${ADMIN_COOKIE}=${rolledToken}`, "content-type": "application/json" },
      body: JSON.stringify({ action: "revoke-other-sessions" }),
    }))
    assert.equal(sessionsWithoutFreshAuth.status, 403)

    const rolledDetails = await getAdminSessionDetails(rolledToken)
    assert.ok(rolledDetails)
    const freshGrant = issueOwnerFreshAuthGrant({ sessionReference: rolledDetails.reference, purpose: "session:revoke_others" })
    assert.ok(freshGrant)
    const sessionsAllowed = await sessionsPost(new NextRequest(INTERNAL_SESSIONS_URL, {
      method: "POST",
      headers: {
        origin: CANONICAL,
        cookie: `${ADMIN_COOKIE}=${rolledToken}`,
        "content-type": "application/json",
        [OWNER_REAUTH_HEADER]: freshGrant.grant,
      },
      body: JSON.stringify({ action: "revoke-other-sessions" }),
    }))
    assert.equal(sessionsAllowed.status, 200)

    const loggedOut = await logoutPost(new NextRequest(INTERNAL_LOGOUT_URL, {
      method: "POST",
      headers: { origin: CANONICAL, cookie: `${ADMIN_COOKIE}=${rolledToken}` },
    }))
    assert.equal(loggedOut.status, 200)
    assert.equal(await verifyAdminSession(rolledToken), false)
    const clearedSession = findCookie(loggedOut, ADMIN_COOKIE)
    assert.ok(clearedSession)
    assertSecureCookie(clearedSession, 0)
  })
})

test("learning review mutation enforces the same trusted origin policy", async () => {
  const savedDeviceId = process.env.FX1_DEVICE_ID
  const savedDeviceToken = process.env.FX1_DEVICE_TOKEN
  delete process.env.FX1_DEVICE_ID
  delete process.env.FX1_DEVICE_TOKEN
  try {
    await withOriginEnv(EXPLICIT_PRODUCTION_ENV, async () => {
      const token = await createAdminSession(ADMIN_EMAIL)
      const context = { params: Promise.resolve({ recordId: "record-1" }) }

      const rejected = await reviewLearningRecord(new NextRequest(INTERNAL_LEARNING_URL, {
        method: "POST",
        headers: { origin: "https://attacker.example", cookie: `${ADMIN_COOKIE}=${token}`, "content-type": "application/json" },
        body: JSON.stringify({ decision: "approve" }),
      }), context)
      assert.equal(rejected.status, 403)

      const accepted = await reviewLearningRecord(new NextRequest(INTERNAL_LEARNING_URL, {
        method: "POST",
        headers: { origin: CANONICAL, cookie: `${ADMIN_COOKIE}=${token}`, "content-type": "application/json" },
        body: JSON.stringify({ decision: "approve" }),
      }), context)
      assert.equal(accepted.status, 503)
    })
  } finally {
    if (savedDeviceId === undefined) delete process.env.FX1_DEVICE_ID
    else process.env.FX1_DEVICE_ID = savedDeviceId
    if (savedDeviceToken === undefined) delete process.env.FX1_DEVICE_TOKEN
    else process.env.FX1_DEVICE_TOKEN = savedDeviceToken
  }
})
