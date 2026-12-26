import test from "node:test"
import assert from "node:assert/strict"
import { NextRequest } from "next/server.js"
import { randomUUID } from "node:crypto"
import "./support/auth-test-database.ts"
import {
  OWNER_FRESH_AUTH_TTL_SECONDS,
  issueOwnerFreshAuthGrant,
  parseOwnerFreshAuthGrant,
  verifyOwnerFreshAuthGrant,
} from "../lib/owner-fresh-auth.ts"
import { OWNER_REAUTH_HEADER } from "../lib/owner-fresh-auth-shared.ts"
import {
  ADMIN_COOKIE,
  clearAdminLoginThrottle,
  createAdminSession,
  getAdminSessionDetails,
  hashAdminPassword,
  revokeAdminSession,
} from "../lib/admin-session.ts"
import { listAuthEvents } from "../lib/admin-auth-store.ts"
import { POST as reauthPost } from "../app/api/admin/reauth/route.ts"
import { POST as sessionsPost } from "../app/api/admin/sessions/route.ts"
import { PATCH as devicePatch } from "../app/api/devices/[id]/route.ts"

const ORIGIN = "https://fx1.example"
const OWNER_EMAIL = "owner@white-hacker.example.test"
const OWNER_PASSWORD = "owner-test-password-12345"
const SECRET = "test-session-secret-that-is-at-least-32-characters"
const NOW = Date.parse("2026-12-25T10:00:00.000Z")
const SESSION_REF = "0123456789abcdef01234567"
const DEVICE_ID = "33333333-3333-4333-8333-333333333333"

process.env.FX1_ADMIN_EMAIL = OWNER_EMAIL
process.env.FX1_ADMIN_PASSWORD_HASH = hashAdminPassword(OWNER_PASSWORD)
delete process.env.FX1_ADMIN_PASSWORD
process.env.FX1_SESSION_SECRET = SECRET
process.env.FX1_APP_ORIGIN = ORIGIN

function request(path: string, init: { method?: string; headers?: Record<string, string>; body?: string; cookie?: string } = {}) {
  return new NextRequest(`${ORIGIN}${path}`, {
    method: init.method ?? "GET",
    headers: {
      origin: ORIGIN,
      ...(init.cookie ? { cookie: `${ADMIN_COOKIE}=${init.cookie}` } : {}),
      ...(init.headers ?? {}),
    },
    body: init.body,
  })
}

test("fresh authorization grants are short-lived, purpose-bound and session-bound", () => {
  const env = { FX1_SESSION_SECRET: SECRET }
  const issued = issueOwnerFreshAuthGrant({ sessionReference: SESSION_REF, purpose: "device:revoke", now: NOW }, { env })
  assert.ok(issued)
  assert.equal(issued.claims.exp - issued.claims.iat, OWNER_FRESH_AUTH_TTL_SECONDS)
  assert.ok(parseOwnerFreshAuthGrant(issued.grant))

  assert.ok(verifyOwnerFreshAuthGrant(issued.grant, { sessionReference: SESSION_REF, purpose: "device:revoke", now: NOW, env }))
  assert.equal(verifyOwnerFreshAuthGrant(issued.grant, { sessionReference: SESSION_REF, purpose: "device:authorize", now: NOW, env }), null)
  assert.equal(verifyOwnerFreshAuthGrant(issued.grant, { sessionReference: "f".repeat(24), purpose: "device:revoke", now: NOW, env }), null)
  assert.equal(verifyOwnerFreshAuthGrant(issued.grant, { sessionReference: SESSION_REF, purpose: "device:revoke", now: NOW + 301_000, env }), null)
  assert.equal(verifyOwnerFreshAuthGrant(issued.grant, { sessionReference: SESSION_REF, purpose: "device:revoke", now: NOW, env: { FX1_SESSION_SECRET: "another-secret-that-is-also-at-least-32-bytes-long" } }), null)
  // Flip the first signature character: the final base64url character carries padding bits that can decode identically.
  const tamperedSignature = `${issued.grant.split(".")[2].startsWith("A") ? "B" : "A"}${issued.grant.split(".")[2].slice(1)}`
  assert.equal(verifyOwnerFreshAuthGrant(`${issued.grant.split(".")[0]}.${issued.grant.split(".")[1]}.${tamperedSignature}`, { sessionReference: SESSION_REF, purpose: "device:revoke", now: NOW, env }), null)
  assert.equal(verifyOwnerFreshAuthGrant(undefined, { sessionReference: SESSION_REF, purpose: "device:revoke", now: NOW, env }), null)

  assert.equal(issueOwnerFreshAuthGrant({ sessionReference: SESSION_REF, purpose: "device:revoke", ttlSeconds: 900 }, { env }), null)
  assert.equal(issueOwnerFreshAuthGrant({ sessionReference: "short", purpose: "device:revoke", now: NOW }, { env }), null)
  assert.equal(issueOwnerFreshAuthGrant({ sessionReference: SESSION_REF, purpose: "device:revoke", now: NOW }, { env: { FX1_SESSION_SECRET: "too-short" } }), null)
  assert.equal(parseOwnerFreshAuthGrant("fx1rea1.not-a.grant"), null)
})

test("re-authorization requires the owner password and issues a purpose-bound grant", async () => {
  await clearAdminLoginThrottle()
  const token = await createAdminSession(OWNER_EMAIL)

  const anonymous = await reauthPost(request("/api/admin/reauth", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ purpose: "session:revoke", password: OWNER_PASSWORD }),
  }))
  assert.equal(anonymous.status, 401)

  const crossOrigin = await reauthPost(request("/api/admin/reauth", {
    method: "POST",
    headers: { origin: "https://attacker.example", "content-type": "application/json", cookie: `${ADMIN_COOKIE}=${token}` },
    body: JSON.stringify({ purpose: "session:revoke", password: OWNER_PASSWORD }),
  }))
  assert.equal(crossOrigin.status, 403)

  const invalidPurpose = await reauthPost(request("/api/admin/reauth", {
    method: "POST",
    cookie: token,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ purpose: "device:everything", password: OWNER_PASSWORD }),
  }))
  assert.equal(invalidPurpose.status, 400)

  const wrongPassword = await reauthPost(request("/api/admin/reauth", {
    method: "POST",
    cookie: token,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ purpose: "session:revoke", password: "not-the-owner-password" }),
  }))
  assert.equal(wrongPassword.status, 401)
  assert.equal("grant" in await wrongPassword.json(), false)

  const granted = await reauthPost(request("/api/admin/reauth", {
    method: "POST",
    cookie: token,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ purpose: "session:revoke", password: OWNER_PASSWORD }),
  }))
  assert.equal(granted.status, 200)
  const payload = await granted.json() as { grant: string; purpose: string; expiresAt: string; ttlSeconds: number }
  assert.equal(payload.purpose, "session:revoke")
  assert.equal(payload.ttlSeconds, OWNER_FRESH_AUTH_TTL_SECONDS)
  assert.ok(Date.parse(payload.expiresAt) > Date.now())
  const claims = verifyOwnerFreshAuthGrant(payload.grant, {
    sessionReference: (await getAdminSessionDetails(token))!.reference,
    purpose: "session:revoke",
    env: { FX1_SESSION_SECRET: SECRET },
  })
  assert.ok(claims)

  const events = await listAuthEvents(10)
  assert.ok(events.some((event) => event.action === "owner_reauth" && event.outcome === "rejected"))
  assert.ok(events.some((event) => event.action === "owner_reauth" && event.outcome === "success" && event.detail.purpose === "session:revoke"))
})

test("sensitive device operations require a matching fresh grant", async () => {
  await clearAdminLoginThrottle()
  const token = await createAdminSession(OWNER_EMAIL)
  const details = await getAdminSessionDetails(token)
  assert.ok(details)
  const context = { params: Promise.resolve({ id: DEVICE_ID }) }

  const body = JSON.stringify({ action: "authorize", permissionProfile: "monitor" })
  const noGrant = await devicePatch(request(`/api/devices/${DEVICE_ID}`, {
    method: "PATCH", cookie: token, headers: { "content-type": "application/json" }, body,
  }), context)
  assert.equal(noGrant.status, 403)
  const noGrantBody = await noGrant.json() as { reauthRequired?: boolean; purpose?: string }
  assert.equal(noGrantBody.reauthRequired, true)
  assert.equal(noGrantBody.purpose, "device:authorize")
  assert.equal(noGrant.headers.get("cache-control"), "no-store")

  const wrongPurpose = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "device:revoke" })
  assert.ok(wrongPurpose)
  const wrong = await devicePatch(request(`/api/devices/${DEVICE_ID}`, {
    method: "PATCH", cookie: token, headers: { "content-type": "application/json", [OWNER_REAUTH_HEADER]: wrongPurpose.grant }, body,
  }), context)
  assert.equal(wrong.status, 403)

  // A valid grant passes the step-up gate; with no device database in tests the route then answers 503.
  const valid = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "device:authorize" })
  assert.ok(valid)
  const passed = await devicePatch(request(`/api/devices/${DEVICE_ID}`, {
    method: "PATCH", cookie: token, headers: { "content-type": "application/json", [OWNER_REAUTH_HEADER]: valid.grant }, body,
  }), context)
  // A valid grant passes the step-up gate: the route then reports either its device registry as
  // unavailable (503, no database configured) or device-not-found (404, database present).
  assert.ok(
    passed.status === 404 || passed.status === 503,
    `expected the fresh grant to pass the step-up gate, received ${passed.status}`,
  )
  const passedBody = await passed.json() as { reauthRequired?: boolean }
  assert.equal(passedBody.reauthRequired, undefined)
})

test("session revocations require fresh authorization and accept the matching grant", async () => {
  await clearAdminLoginThrottle()
  const token = await createAdminSession(OWNER_EMAIL)
  const details = await getAdminSessionDetails(token)
  assert.ok(details)

  const actionBody = (action: string, extra: Record<string, unknown> = {}) => JSON.stringify({ action, ...extra })
  const noGrant = await sessionsPost(request("/api/admin/sessions", {
    method: "POST", cookie: token, headers: { "content-type": "application/json" }, body: actionBody("revoke-remembered-device", { id: randomUUID() }),
  }))
  assert.equal(noGrant.status, 403)
  assert.equal((await noGrant.json() as { reauthRequired?: boolean }).reauthRequired, true)

  const wrongGrant = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "session:revoke" })
  assert.ok(wrongGrant)
  const wrong = await sessionsPost(request("/api/admin/sessions", {
    method: "POST", cookie: token, headers: { "content-type": "application/json", [OWNER_REAUTH_HEADER]: wrongGrant.grant }, body: actionBody("revoke-remembered-device", { id: randomUUID() }),
  }))
  assert.equal(wrong.status, 403)

  const okGrant = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "session:revoke_remembered_device" })
  assert.ok(okGrant)
  const accepted = await sessionsPost(request("/api/admin/sessions", {
    method: "POST", cookie: token, headers: { "content-type": "application/json", [OWNER_REAUTH_HEADER]: okGrant.grant }, body: actionBody("revoke-remembered-device", { id: randomUUID() }),
  }))
  assert.equal(accepted.status, 404)

  const revokeOthers = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "session:revoke_others" })
  assert.ok(revokeOthers)
  const revokedOthers = await sessionsPost(request("/api/admin/sessions", {
    method: "POST", cookie: token, headers: { "content-type": "application/json", [OWNER_REAUTH_HEADER]: revokeOthers.grant }, body: actionBody("revoke-other-sessions"),
  }))
  assert.equal(revokedOthers.status, 200)

  const events = await listAuthEvents(20)
  assert.ok(events.some((event) => event.action === "owner_authorization_denied" && event.outcome === "fresh_auth_required"))
})

test("a revoked owner session cannot use a previously issued fresh grant", async () => {
  await clearAdminLoginThrottle()
  const token = await createAdminSession(OWNER_EMAIL)
  const details = await getAdminSessionDetails(token)
  assert.ok(details)
  const grant = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "session:revoke" })
  assert.ok(grant)
  await revokeAdminSession(token)
  const response = await devicePatch(request(`/api/devices/${DEVICE_ID}`, {
    method: "PATCH", cookie: token, headers: { "content-type": "application/json", [OWNER_REAUTH_HEADER]: grant.grant }, body: JSON.stringify({ action: "revoke" }),
  }), { params: Promise.resolve({ id: DEVICE_ID }) })
  assert.equal(response.status, 401)
})
