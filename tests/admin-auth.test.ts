import test from "node:test"
import assert from "node:assert/strict"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { POST as loginPost } from "../app/api/admin/login/route.ts"
import { POST as logoutPost } from "../app/api/admin/logout/route.ts"
import { POST as renewPost } from "../app/api/admin/session/renew/route.ts"
import {
  authenticateAdmin,
  checkAdminLoginThrottle,
  clearAdminLoginThrottle,
  createAdminSession,
  createRememberedDevice,
  hashAdminPassword,
  isAdminAuthConfigured,
  renewAdminSessionFromRememberedDevice,
  revokeAdminSession,
  revokeRememberedDeviceByToken,
  verifyAdminSession,
} from "../lib/admin-session.ts"

process.env.FX1_ADMIN_EMAIL = "fx1faucet@gmail.com"
const testPassword = "a-very-long-test-password"
process.env.FX1_ADMIN_PASSWORD_HASH = hashAdminPassword(testPassword)
delete process.env.FX1_ADMIN_PASSWORD
process.env.FX1_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"

test("only the configured admin email and password authenticate", () => {
  assert.equal(authenticateAdmin("fx1faucet@gmail.com", testPassword), true)
  assert.equal(authenticateAdmin("someone@example.com", testPassword), false)
  assert.equal(authenticateAdmin("fx1faucet@gmail.com", "wrong-password"), false)
})

test("scrypt verifiers use unique salts and legacy password configuration remains available during migration", () => {
  const first = hashAdminPassword(testPassword)
  const second = hashAdminPassword(testPassword)
  assert.notEqual(first, second)
  const savedHash = process.env.FX1_ADMIN_PASSWORD_HASH
  try {
    delete process.env.FX1_ADMIN_PASSWORD_HASH
    process.env.FX1_ADMIN_PASSWORD = testPassword
    assert.equal(authenticateAdmin("fx1faucet@gmail.com", testPassword), true)
    process.env.FX1_ADMIN_PASSWORD_HASH = first
    assert.equal(authenticateAdmin("fx1faucet@gmail.com", testPassword), true)
  } finally {
    process.env.FX1_ADMIN_PASSWORD_HASH = savedHash
    delete process.env.FX1_ADMIN_PASSWORD
  }
})

test("admin authentication requires a sufficiently long password, valid hash, auth store, and session secret", async () => {
  assert.equal(await isAdminAuthConfigured(), true)
  const passwordHash = process.env.FX1_ADMIN_PASSWORD_HASH
  const secret = process.env.FX1_SESSION_SECRET
  try {
    process.env.FX1_ADMIN_PASSWORD_HASH = "short"
    assert.equal(await isAdminAuthConfigured(), false)
    delete process.env.FX1_ADMIN_PASSWORD_HASH
    process.env.FX1_ADMIN_PASSWORD = "short"
    assert.equal(await isAdminAuthConfigured(), false)
    process.env.FX1_ADMIN_PASSWORD_HASH = passwordHash
    delete process.env.FX1_ADMIN_PASSWORD
    process.env.FX1_SESSION_SECRET = "short"
    assert.equal(await isAdminAuthConfigured(), false)
  } finally {
    process.env.FX1_ADMIN_PASSWORD_HASH = passwordHash
    delete process.env.FX1_ADMIN_PASSWORD
    process.env.FX1_SESSION_SECRET = secret
  }
})

test("signed admin sessions validate and expire", async () => {
  const now = 1_800_000_000_000
  const token = await createAdminSession("fx1faucet@gmail.com", now)
  assert.equal(await verifyAdminSession(token, now), true)
  assert.equal(await verifyAdminSession(token, now + 13 * 60 * 60 * 1000), false)
})

test("server-side session revocation immediately invalidates an otherwise valid cookie", async () => {
  const token = await createAdminSession("fx1faucet@gmail.com")
  assert.equal(await verifyAdminSession(token), true)
  await revokeAdminSession(token)
  assert.equal(await verifyAdminSession(token), false)
})

test("persistent login throttle allows five attempts, blocks the sixth, then resets", async () => {
  await clearAdminLoginThrottle()
  const now = 1_800_000_000_000
  for (let attempt = 0; attempt < 5; attempt++) assert.equal(await checkAdminLoginThrottle(now), true)
  assert.equal(await checkAdminLoginThrottle(now), false)
  assert.equal(await checkAdminLoginThrottle(now + 61_000), true)
  await clearAdminLoginThrottle()
})

test("concurrent throttle requests are serialized by the auth store", async () => {
  await clearAdminLoginThrottle()
  const now = 1_800_000_061_000
  const results = await Promise.all(Array.from({ length: 20 }, () => Promise.resolve(checkAdminLoginThrottle(now))))
  assert.equal(results.filter(Boolean).length, 5)
  await clearAdminLoginThrottle()
})

test("spoofed forwarding headers cannot obtain separate login throttle buckets", async () => {
  await clearAdminLoginThrottle()
  const origin = "https://fx1.example"
  for (let attempt = 1; attempt <= 5; attempt++) {
    const request = new NextRequest(`${origin}/api/admin/login`, {
      method: "POST",
      headers: {
        origin,
        "content-type": "application/json",
        "x-forwarded-for": `198.51.100.${attempt}`,
      },
      body: JSON.stringify({ email: "fx1faucet@gmail.com", password: "incorrect-password" }),
    })
    assert.equal((await loginPost(request)).status, 401)
  }
  const spoofedRetry = new NextRequest(`${origin}/api/admin/login`, {
    method: "POST",
    headers: {
      origin,
      "content-type": "application/json",
      "x-forwarded-for": "203.0.113.77",
    },
    body: JSON.stringify({ email: "fx1faucet@gmail.com", password: "incorrect-password" }),
  })
  assert.equal((await loginPost(spoofedRetry)).status, 429)
  await clearAdminLoginThrottle()
})

test("logout revokes the persisted session before expiring its cookie", async () => {
  const token = await createAdminSession("fx1faucet@gmail.com")
  const request = new NextRequest("https://fx1.example/api/admin/logout", {
    method: "POST",
    headers: {
      origin: "https://fx1.example",
      cookie: `fx1_admin_session=${token}`,
    },
  })
  const response = await logoutPost(request)
  assert.equal(response.status, 200)
  assert.equal(await verifyAdminSession(token), false)
  assert.match(response.headers.get("set-cookie") || "", /Max-Age=0/)
})

test("tampered and malformed sessions are rejected", async () => {
  const token = await createAdminSession("fx1faucet@gmail.com")
  assert.equal(await verifyAdminSession(token + "x"), false)
  assert.equal(await verifyAdminSession("not-a-session"), false)
  assert.equal(await verifyAdminSession(undefined), false)
})

test("missing or short server secrets fail closed", async () => {
  const original = process.env.FX1_SESSION_SECRET
  const token = await createAdminSession("fx1faucet@gmail.com")
  process.env.FX1_SESSION_SECRET = "short"
  assert.equal(await verifyAdminSession(token), false)
  process.env.FX1_SESSION_SECRET = original
})

test("login with rememberDevice issues a remembered device and rotation-based renewal", async () => {
  await clearAdminLoginThrottle()
  const loginResponse = await loginPost(new NextRequest("https://fx1.example/api/admin/login", {
    method: "POST",
    headers: { origin: "https://fx1.example", "content-type": "application/json", "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36" },
    body: JSON.stringify({ email: "fx1faucet@gmail.com", password: testPassword, rememberDevice: true }),
  }))
  assert.equal(loginResponse.status, 200)
  const setCookies = loginResponse.headers.getSetCookie()
  const deviceCookie = setCookies.find((value) => value.startsWith("fx1_owner_device="))
  assert.ok(deviceCookie, "remembered device cookie is issued")
  const deviceToken = deviceCookie.split(";")[0].slice("fx1_owner_device=".length)

  const renewed = await renewAdminSessionFromRememberedDevice(deviceToken)
  assert.ok(renewed)
  assert.notEqual(renewed.deviceToken, deviceToken)
  assert.equal(await verifyAdminSession(renewed.sessionToken), true)
  // The rotated token is single-use: the previous token no longer renews.
  assert.equal(await renewAdminSessionFromRememberedDevice(deviceToken), null)
  // Revoking the remembered device invalidates its current token.
  assert.equal(await revokeRememberedDeviceByToken(renewed.deviceToken), true)
  assert.equal(await renewAdminSessionFromRememberedDevice(renewed.deviceToken), null)
})

test("renewal endpoint rejects cross-origin requests and missing device cookies", async () => {
  const crossOrigin = await renewPost(new NextRequest("https://fx1.example/api/admin/session/renew", {
    method: "POST",
    headers: { origin: "https://attacker.example" },
  }))
  assert.equal(crossOrigin.status, 403)

  const anonymous = await renewPost(new NextRequest("https://fx1.example/api/admin/session/renew", {
    method: "POST",
    headers: { origin: "https://fx1.example" },
  }))
  assert.equal(anonymous.status, 401)
})

test("remembered device cookies are bound to the issuing account", async () => {
  const issued = await createRememberedDevice({ email: "fx1faucet@gmail.com" })
  const renewed = await renewAdminSessionFromRememberedDevice(issued.token)
  assert.ok(renewed)
  assert.equal(renewed.email, "fx1faucet@gmail.com")
  assert.equal(await revokeRememberedDeviceByToken(renewed.deviceToken), true)
})
