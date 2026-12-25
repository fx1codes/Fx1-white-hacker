import test from "node:test"
import assert from "node:assert/strict"
import { generateKeyPairSync, verify } from "node:crypto"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import {
  OWNER_ASSERTION_HEADER,
  OWNER_SESSION_ASSERTION_VERSION,
  OWNER_SESSION_REVOCATION_PATH,
  canonicalizeOwnerSessionAssertion,
  createOwnerSessionAssertion,
  isOwnerSessionScope,
  parseOwnerSessionAssertion,
  verifyOwnerSessionAssertion,
  type OwnerSessionAssertionClaims,
} from "../lib/owner-session-assertion.ts"
import { SHADOWCORE_REQUESTABLE_PERMISSIONS } from "../lib/shadowcore-config.ts"
import {
  canonicalizeShadowcoreRequest,
  callShadowcoreLearning,
  callShadowcoreOwnerRevocation,
  verifyShadowcoreHeartAuthorization,
} from "../lib/shadowcore-client.ts"
import {
  propagateShadowcoreRevocations,
  recordOwnerSessionRevocation,
  summarizeShadowcoreRevocations,
} from "../lib/shadowcore-revocations.ts"
import { ADMIN_COOKIE, configuredAdminEmail, createAdminSession, revokeAdminSession } from "../lib/admin-session.ts"
import { POST as reviewLearningRecord } from "../app/api/learning/[recordId]/route.ts"

const ACCOUNT_ID = `fx1_${"e".repeat(64)}`
const SESSION_REF = "a".repeat(24)
const DEVICE_ID = "device-test"
const KEY_ID = "white-hacker-contract"
const NOW = Date.parse("2026-12-24T12:00:00.000Z")
const { privateKey, publicKey } = generateKeyPairSync("ed25519")
const otherPair = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()
const otherPublicKeyPem = otherPair.publicKey.export({ type: "spki", format: "pem" }).toString()
const ENV = {
  NODE_ENV: "production",
  SHADOWCORE_ORIGIN: "https://shadowcore.example.test",
  SHADOWCORE_SERVICE_KEY_ID: KEY_ID,
  SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
}
const NONCE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"

function assertionInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionReference: SESSION_REF,
    accountId: ACCOUNT_ID,
    deviceId: DEVICE_ID,
    scopes: ["brain:query"] as const,
    requestNonce: NONCE,
    now: NOW,
    ...overrides,
  }
}

test("owner session assertions are short-lived, scoped, nonce-bound and Ed25519 verified", () => {
  const created = createOwnerSessionAssertion(assertionInput(), { env: ENV })
  assert.ok(created)
  assert.equal(created.claims.version, OWNER_SESSION_ASSERTION_VERSION)
  assert.equal(created.claims.serviceId, "white-hacker")
  assert.equal(created.claims.keyId, KEY_ID)
  assert.equal(created.claims.expiresAt - created.claims.issuedAt, 60)
  assert.ok(parseOwnerSessionAssertion(created.token))

  const verified = verifyOwnerSessionAssertion(created.token, {
    publicKeyPem,
    expectedKeyId: KEY_ID,
    expectedNonce: NONCE,
    requiredScope: "brain:query",
    now: NOW,
  })
  assert.deepEqual(verified, created.claims)

  assert.equal(verifyOwnerSessionAssertion(created.token, {
    publicKeyPem, expectedKeyId: KEY_ID, expectedNonce: NONCE, requiredScope: "learning:read", now: NOW,
  }), null)
  assert.equal(verifyOwnerSessionAssertion(created.token, {
    publicKeyPem, expectedKeyId: KEY_ID, expectedNonce: "ZYXWVUTSRQPONMLKJIHGFEDCBA987654", now: NOW,
  }), null)
  assert.equal(verifyOwnerSessionAssertion(created.token, {
    publicKeyPem, expectedKeyId: KEY_ID, expectedNonce: NONCE, now: NOW + 61_000,
  }), null)
  assert.equal(verifyOwnerSessionAssertion(created.token, {
    publicKeyPem: otherPublicKeyPem, expectedKeyId: KEY_ID, expectedNonce: NONCE, now: NOW,
  }), null)
  assert.equal(verifyOwnerSessionAssertion(`${created.token}x`, {
    publicKeyPem, expectedKeyId: KEY_ID, expectedNonce: NONCE, now: NOW,
  }), null)
  assert.equal(createOwnerSessionAssertion(assertionInput({ ttlSeconds: 121 }), { env: ENV }), null)
  assert.equal(createOwnerSessionAssertion(assertionInput({ scopes: [] }), { env: ENV }), null)
  assert.equal(createOwnerSessionAssertion(assertionInput(), {
    env: { ...ENV, SHADOWCORE_SERVICE_PRIVATE_KEY: "not-a-key" },
  }), null)
})

test("devices:read can be signed into an owner assertion and unauthorized scopes stay rejected", () => {
  const signed = createOwnerSessionAssertion(assertionInput({ scopes: ["devices:read"] }), { env: ENV })
  assert.ok(signed)
  assert.deepEqual(signed.claims.scopes, ["devices:read"])
  assert.equal(isOwnerSessionScope("devices:read"), true)

  const verified = verifyOwnerSessionAssertion(signed.token, {
    publicKeyPem,
    expectedKeyId: KEY_ID,
    expectedNonce: NONCE,
    requiredScope: "devices:read",
    now: NOW,
  })
  assert.deepEqual(verified, signed.claims)
  assert.equal(verifyOwnerSessionAssertion(signed.token, {
    publicKeyPem, expectedKeyId: KEY_ID, expectedNonce: NONCE, requiredScope: "devices:manage", now: NOW,
  }), null)

  for (const unauthorized of ["devices:write", "shell:exec", "devices:read:all"]) {
    assert.equal(createOwnerSessionAssertion(assertionInput({ scopes: [unauthorized] }), { env: ENV }), null)
    assert.equal(createOwnerSessionAssertion(assertionInput({ scopes: ["devices:read", unauthorized] }), { env: ENV }), null)
  }

  const forgedClaims: OwnerSessionAssertionClaims = { ...signed.claims, scopes: ["devices:read", "shell:exec"] as OwnerSessionAssertionClaims["scopes"] }
  const forgedPayload = Buffer.from(JSON.stringify(forgedClaims), "utf8").toString("base64url")
  const forgedToken = `${forgedPayload}.${signed.token.split(".")[1]}`
  assert.equal(parseOwnerSessionAssertion(forgedToken), null)
  assert.equal(verifyOwnerSessionAssertion(forgedToken, {
    publicKeyPem, expectedKeyId: KEY_ID, expectedNonce: NONCE, requiredScope: "devices:read", now: NOW,
  }), null)

  assert.ok(SHADOWCORE_REQUESTABLE_PERMISSIONS.includes("devices:read"))
})

test("privileged learning calls carry an owner assertion bound to the exact service nonce", async () => {
  let captured: { url: URL; init?: RequestInit } | undefined
  const result = await callShadowcoreLearning("learning/feedback", {
    accountId: ACCOUNT_ID, deviceId: DEVICE_ID, deviceToken: "device-token", category: "note", note: "example",
  }, {
    env: ENV,
    ownerSession: { sessionReference: SESSION_REF, accountId: ACCOUNT_ID, deviceId: DEVICE_ID },
    nonceFactory: () => NONCE,
    fetcher: async (input, init) => {
      captured = { url: new URL(String(input)), init }
      return Response.json({ accepted: true }, { status: 201 })
    },
  })
  assert.equal(result.state, "response")
  assert.ok(captured)
  const headers = new Headers(captured.init?.headers)
  const token = headers.get(OWNER_ASSERTION_HEADER)
  assert.ok(token)
  const claims = verifyOwnerSessionAssertion(token, {
    publicKeyPem,
    expectedKeyId: KEY_ID,
    expectedNonce: headers.get("x-fx1-nonce") ?? "",
    requiredScope: "feedback:write",
    now: Date.now(),
  })
  assert.ok(claims)
  assert.equal(claims.sessionRef, SESSION_REF)
  assert.equal(claims.accountId, ACCOUNT_ID)
  assert.equal(claims.deviceId, DEVICE_ID)

  const rawBody = Buffer.from(String(captured.init?.body), "utf8")
  const canonical = canonicalizeShadowcoreRequest({
    serviceId: "white-hacker",
    keyId: KEY_ID,
    method: "POST",
    originalUrl: captured.url.pathname,
    timestamp: headers.get("x-fx1-timestamp") ?? "",
    nonce: headers.get("x-fx1-nonce") ?? "",
    rawBody,
  })
  assert.equal(verify(null, canonical, publicKey, Buffer.from(headers.get("x-fx1-signature") ?? "", "base64url")), true)
})

test("owner assertions are rejected when claims are tampered without a valid signature", () => {
  const created = createOwnerSessionAssertion(assertionInput(), { env: ENV })
  assert.ok(created)
  const tampered: OwnerSessionAssertionClaims = { ...created.claims, sessionRef: "b".repeat(24) }
  assert.notEqual(canonicalizeOwnerSessionAssertion(tampered).toString("utf8"), canonicalizeOwnerSessionAssertion(created.claims).toString("utf8"))
  const [payload, signature] = created.token.split(".")
  const tamperedPayload = Buffer.from(JSON.stringify(tampered), "utf8").toString("base64url")
  assert.equal(verifyOwnerSessionAssertion(`${tamperedPayload}.${signature}`, {
    publicKeyPem, expectedKeyId: KEY_ID, expectedNonce: NONCE, now: Date.now(),
  }), null)
  assert.equal(verifyOwnerSessionAssertion(payload, {
    publicKeyPem, expectedKeyId: KEY_ID, expectedNonce: NONCE, now: Date.now(),
  }), null)
})

test("HEART verification requires the service identity and the owner scope before privileged access", async () => {
  let verifyRequest: { url: URL; init?: RequestInit } | undefined
  const verified = await verifyShadowcoreHeartAuthorization("brain:query", {
    env: ENV,
    ownerSession: { sessionReference: SESSION_REF, accountId: ACCOUNT_ID, deviceId: DEVICE_ID },
    nonceFactory: () => NONCE,
    fetcher: async (input, init) => {
      verifyRequest = { url: new URL(String(input)), init }
      return Response.json({
        authenticated: true,
        serviceId: "white-hacker",
        keyId: KEY_ID,
        permissions: ["service:verify", "brain:query"],
      })
    },
  })
  assert.equal(verified.state, "verified")
  assert.ok(verifyRequest)
  assert.equal(verifyRequest.url.pathname, "/api/integrations/white-hacker/v1/auth/verify")
  const headers = new Headers(verifyRequest.init?.headers)
  const token = headers.get(OWNER_ASSERTION_HEADER)
  assert.ok(token)
  const claims = verifyOwnerSessionAssertion(token, {
    publicKeyPem,
    expectedKeyId: KEY_ID,
    expectedNonce: headers.get("x-fx1-nonce") ?? "",
    requiredScope: "brain:query",
    now: Date.now(),
  })
  assert.ok(claims)

  const denied = await verifyShadowcoreHeartAuthorization("brain:query", {
    env: ENV,
    fetcher: async () => Response.json({
      authenticated: true,
      serviceId: "white-hacker",
      keyId: KEY_ID,
      permissions: ["service:verify"],
    }),
  })
  assert.equal(denied.state, "permission_denied")

  const unavailable = await verifyShadowcoreHeartAuthorization("brain:query", {
    env: ENV,
    fetcher: async () => { throw new TypeError("offline") },
  })
  assert.equal(unavailable.state, "service_unavailable")

  const notConfigured = await verifyShadowcoreHeartAuthorization("brain:query", { env: {} })
  assert.equal(notConfigured.state, "not_configured")
})

test("revocation propagation delivers queued revocations and retries transient failures", async () => {
  process.env.FX1_ADMIN_EMAIL = "owner@white-hacker.example.test"
  process.env.FX1_ACCOUNT_ID = ACCOUNT_ID
  const firstRef = "11223344556677889900aabb"
  const secondRef = "11223344556677889900aacc"
  const thirdRef = "11223344556677889900aadd"

  assert.equal(await recordOwnerSessionRevocation({ sessionReference: firstRef, now: NOW }), true)
  assert.equal(await recordOwnerSessionRevocation({ sessionReference: firstRef, now: NOW }), false)
  const initial = await summarizeShadowcoreRevocations()
  assert.equal(initial.pending, 1)

  const deliveredBodies: Array<Record<string, unknown>> = []
  const delivered = await propagateShadowcoreRevocations({
    now: () => NOW,
    clientOptions: {
      env: ENV,
      fetcher: async (input, init) => {
        assert.equal(new URL(String(input)).pathname, OWNER_SESSION_REVOCATION_PATH)
        deliveredBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>)
        return Response.json({ revoked: true })
      },
    },
  })
  assert.equal(delivered.state, "completed")
  assert.equal(delivered.deliveredThisRun, 1)
  assert.equal(deliveredBodies.length, 1)
  assert.equal(deliveredBodies[0]?.version, OWNER_SESSION_ASSERTION_VERSION)
  assert.equal(deliveredBodies[0]?.sessionRef, firstRef)
  assert.equal(deliveredBodies[0]?.accountId, ACCOUNT_ID)
  assert.equal(deliveredBodies[0]?.idempotencyKey, `owner-session:${firstRef}`)
  const afterDelivery = await summarizeShadowcoreRevocations()
  assert.equal(afterDelivery.pending, 0)
  assert.equal(afterDelivery.delivered, 1)

  await recordOwnerSessionRevocation({ sessionReference: secondRef, now: NOW })
  const retried = await propagateShadowcoreRevocations({
    now: () => NOW,
    clientOptions: { env: ENV, fetcher: async () => new Response(null, { status: 503 }) },
  })
  assert.equal(retried.pending, 1)
  assert.equal(retried.failed, 0)
  assert.equal(retried.lastError, "service_unavailable")

  await recordOwnerSessionRevocation({ sessionReference: thirdRef, now: NOW })
  const missingEndpoint = await propagateShadowcoreRevocations({
    limit: 10,
    now: () => NOW,
    clientOptions: { env: ENV, fetcher: async () => new Response(null, { status: 404 }) },
  })
  assert.equal(missingEndpoint.pending, 2)
  assert.equal(missingEndpoint.failed, 0)
  assert.equal(missingEndpoint.lastError, "endpoint_not_found")

  const permissionDenied = await propagateShadowcoreRevocations({
    limit: 10,
    now: () => NOW,
    clientOptions: { env: ENV, fetcher: async () => new Response(null, { status: 403 }) },
  })
  assert.equal(permissionDenied.failed, 2)
  assert.equal(permissionDenied.lastError, "permission_denied")
})

test("local owner session revocation records a durable propagation event", async () => {
  process.env.FX1_ADMIN_EMAIL = "owner@white-hacker.example.test"
  process.env.FX1_ACCOUNT_ID = ACCOUNT_ID
  process.env.FX1_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
  const before = await summarizeShadowcoreRevocations()
  const email = configuredAdminEmail()
  assert.ok(email)
  const token = await createAdminSession(email)
  await revokeAdminSession(token, NOW)
  const after = await summarizeShadowcoreRevocations()
  assert.equal(after.total, before.total + 1)
  assert.equal(after.pending, before.pending + 1)
})

test("learning review enforces HEART owner authorization and forwards the assertion", async () => {
  Reflect.set(process.env, "NODE_ENV", "development")
  process.env.SHADOWCORE_ORIGIN = "http://127.0.0.1:3000"
  process.env.SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV = "true"
  process.env.SHADOWCORE_SERVICE_KEY_ID = KEY_ID
  process.env.SHADOWCORE_SERVICE_PRIVATE_KEY = privateKeyPem
  process.env.FX1_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
  process.env.FX1_ADMIN_EMAIL = "owner@white-hacker.example.test"
  process.env.FX1_ACCOUNT_ID = ACCOUNT_ID
  process.env.FX1_DEVICE_ID = DEVICE_ID
  process.env.FX1_DEVICE_TOKEN = "device-token"
  const originalFetch = globalThis.fetch
  try {
    const calls: Array<{ url: URL; init?: RequestInit }> = []
    globalThis.fetch = async (input, init) => {
      const url = new URL(String(input))
      calls.push({ url, init })
      if (url.pathname.endsWith("/auth/verify")) {
        return Response.json({
          authenticated: true,
          serviceId: "white-hacker",
          keyId: KEY_ID,
          permissions: ["service:verify", "learning:review"],
        })
      }
      if (url.pathname.endsWith("/learning/records/record-1/review")) {
        return Response.json({ recordId: "record-1", status: "approved" })
      }
      return new Response(null, { status: 404 })
    }
    const email = configuredAdminEmail()
    assert.ok(email)
    const cookie = `${ADMIN_COOKIE}=${await createAdminSession(email)}`
    const response = await reviewLearningRecord(new NextRequest("https://white-hacker.example.test/api/learning/record-1", {
      method: "POST",
      headers: { origin: "https://white-hacker.example.test", cookie, "content-type": "application/json" },
      body: JSON.stringify({ decision: "approve" }),
    }), { params: Promise.resolve({ recordId: "record-1" }) })
    assert.equal(response.status, 200)
    assert.equal(calls.length, 2)
    for (const call of calls) {
      const headers = new Headers(call.init?.headers)
      const token = headers.get(OWNER_ASSERTION_HEADER)
      assert.ok(token)
      const claims = verifyOwnerSessionAssertion(token, {
        publicKeyPem,
        expectedKeyId: KEY_ID,
        expectedNonce: headers.get("x-fx1-nonce") ?? "",
        requiredScope: "learning:review",
        now: Date.now(),
      })
      assert.ok(claims)
    }

    const deniedAttempts: string[] = []
    globalThis.fetch = async (input) => {
      const url = new URL(String(input))
      deniedAttempts.push(url.pathname)
      return Response.json({
        authenticated: true,
        serviceId: "white-hacker",
        keyId: KEY_ID,
        permissions: ["service:verify"],
      })
    }
    const deniedResponse = await reviewLearningRecord(new NextRequest("https://white-hacker.example.test/api/learning/record-1", {
      method: "POST",
      headers: { origin: "https://white-hacker.example.test", cookie, "content-type": "application/json" },
      body: JSON.stringify({ decision: "approve" }),
    }), { params: Promise.resolve({ recordId: "record-1" }) })
    assert.equal(deniedResponse.status, 403)
    assert.deepEqual(deniedAttempts, ["/api/integrations/white-hacker/v1/auth/verify"])
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("owner session revocation endpoint calls sign the exact payload", async () => {
  let captured: { url: URL; init?: RequestInit } | undefined
  const result = await callShadowcoreOwnerRevocation({ sessionRef: SESSION_REF, reason: "test" }, {
    env: ENV,
    nonceFactory: () => NONCE,
    fetcher: async (input, init) => {
      captured = { url: new URL(String(input)), init }
      return Response.json({ revoked: true })
    },
  })
  assert.equal(result.state, "response")
  assert.ok(captured)
  assert.equal(captured.url.pathname, OWNER_SESSION_REVOCATION_PATH)
  const headers = new Headers(captured.init?.headers)
  const rawBody = Buffer.from(String(captured.init?.body), "utf8")
  const canonical = canonicalizeShadowcoreRequest({
    serviceId: "white-hacker",
    keyId: KEY_ID,
    method: "POST",
    originalUrl: OWNER_SESSION_REVOCATION_PATH,
    timestamp: headers.get("x-fx1-timestamp") ?? "",
    nonce: headers.get("x-fx1-nonce") ?? "",
    rawBody,
  })
  assert.equal(verify(null, canonical, publicKey, Buffer.from(headers.get("x-fx1-signature") ?? "", "base64url")), true)
})
