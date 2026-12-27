import assert from "node:assert/strict"
import { generateKeyPairSync, verify } from "node:crypto"
import test from "node:test"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { ADMIN_COOKIE, createAdminSession, getAdminSessionDetails } from "../lib/admin-session.ts"
import { OWNER_REAUTH_HEADER } from "../lib/owner-fresh-auth-shared.ts"
import { issueOwnerFreshAuthGrant, verifyOwnerFreshAuthGrant } from "../lib/owner-fresh-auth.ts"
import {
  OWNER_ASSERTION_HEADER,
  OWNER_SESSION_SCOPES,
  verifyOwnerSessionAssertion,
} from "../lib/owner-session-assertion.ts"
import {
  DEFAULT_REQUESTED_PERMISSIONS,
  SHADOWCORE_EXPLICIT_ONLY_PERMISSIONS,
  SHADOWCORE_GRANTABLE_PERMISSIONS,
  SHADOWCORE_MANDATORY_PERMISSIONS,
  SHADOWCORE_REQUESTABLE_PERMISSIONS,
  SHADOWCORE_SERVICE_PERMISSIONS,
  describeLearningDeleteGrantChange,
  evaluateShadowcoreConfig,
  pickPortalShadowcoreValues,
} from "../lib/shadowcore-config.ts"
import {
  canonicalizeShadowcoreRequest,
  callShadowcoreLearning,
  ownerScopeForEndpoint,
} from "../lib/shadowcore-client.ts"
import { executeLearningRecordDelete, LEARNING_DELETE_SCOPE } from "../lib/learning-delete.ts"
import { DELETE as deleteLearningRecord } from "../app/api/learning/[recordId]/route.ts"
import { GET as getLearning } from "../app/api/learning/route.ts"
import {
  GET as getConfig,
  POST as saveConfig,
  DELETE as clearConfig,
} from "../app/api/shadowcore/config/route.ts"
import {
  closeShadowcoreConfigStore,
  deletePortalShadowcoreConfig,
  resetShadowcorePortalConfigCache,
} from "../lib/shadowcore-config-store.ts"

const APP_ORIGIN = "https://white-hacker.example.test"
const SHADOWCORE_ORIGIN = "https://shadowcore.example.test"
const ADMIN_EMAIL = "owner@white-hacker.example.test"
const SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
const KEY_ID = "white-hacker-learning-delete"
const DEVICE_ID = "9a7c1f2e-3b4d-4c5e-8f6a-7b8c9d0e1f2a"
const DEVICE_TOKEN = "D".repeat(43)
const ACCOUNT_ID = `fx1_${"e".repeat(64)}`
const SESSION_REF = "0123456789abcdef01234567"
const NONCE = "nonce_for_learning_delete_test_0001"
const RECORD_ID = "7b2f5e1a-9c3d-4e8f-a1b2-c3d4e5f60718"

const { privateKey, publicKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()

const CLIENT_ENV = {
  NODE_ENV: "production",
  SHADOWCORE_ORIGIN,
  SHADOWCORE_SERVICE_KEY_ID: KEY_ID,
  SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
}

Reflect.set(process.env, "NODE_ENV", "production")
process.env.FX1_APP_ORIGIN = APP_ORIGIN
delete process.env.FX1_APPROVED_ORIGINS
delete process.env.VERCEL_PROJECT_PRODUCTION_URL
delete process.env.VERCEL_BRANCH_URL
delete process.env.VERCEL_URL
process.env.SHADOWCORE_ORIGIN = SHADOWCORE_ORIGIN
process.env.SHADOWCORE_SERVICE_KEY_ID = KEY_ID
process.env.SHADOWCORE_SERVICE_PRIVATE_KEY = privateKeyPem
delete process.env.SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV
process.env.FX1_SESSION_SECRET = SESSION_SECRET
process.env.FX1_ADMIN_EMAIL = ADMIN_EMAIL
process.env.FX1_ACCOUNT_ID = ACCOUNT_ID
process.env.FX1_DEVICE_ID = DEVICE_ID
process.env.FX1_DEVICE_TOKEN = DEVICE_TOKEN
// The workstation audit store is Neon-backed; removing database URLs simulates an
// unavailable audit store so the fail-closed deletion path can be verified.
for (const name of ["POSTGRES_URL", "DATABASE_URL", "DATABASE_URL_UNPOOLED", "POSTGRES_URL_NON_POOLING"]) {
  delete process.env[name]
}

const OWNER_SESSION = { sessionReference: SESSION_REF, accountId: ACCOUNT_ID, deviceId: DEVICE_ID }

test.afterEach(async () => {
  await deletePortalShadowcoreConfig()
  resetShadowcorePortalConfigCache()
  closeShadowcoreConfigStore()
})

function deleteRequest(
  recordId: string,
  options: { cookie?: string; origin?: string; grant?: string; method?: string } = {},
) {
  const headers = new Headers({ origin: options.origin ?? APP_ORIGIN })
  if (options.cookie) headers.set("cookie", options.cookie)
  if (options.grant) headers.set(OWNER_REAUTH_HEADER, options.grant)
  return new NextRequest(`${APP_ORIGIN}/api/learning/${recordId}`, { method: options.method ?? "DELETE", headers })
}

function configRequest(
  method: string,
  options: { body?: unknown; cookie?: string; origin?: string; headers?: Record<string, string> } = {},
) {
  const headers = new Headers({ origin: options.origin ?? APP_ORIGIN })
  if (options.cookie) headers.set("cookie", options.cookie)
  if (options.body !== undefined) headers.set("content-type", "application/json")
  for (const [name, value] of Object.entries(options.headers ?? {})) headers.set(name, value)
  return new NextRequest(`${APP_ORIGIN}/api/shadowcore/config`, {
    method,
    headers,
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
  })
}

async function ownerSessionToken() {
  return createAdminSession(ADMIN_EMAIL)
}

/** One verified owner session; fresh grants are always bound to this session reference. */
async function ownerSession() {
  const token = await ownerSessionToken()
  const details = await getAdminSessionDetails(token)
  assert.ok(details)
  return { token, cookie: `${ADMIN_COOKIE}=${token}`, reference: details.reference }
}

function grantFor(
  reference: string,
  purpose: "learning:record_delete" | "shadowcore:delete_permission" | "engine:config_write",
): string {
  const issued = issueOwnerFreshAuthGrant({ sessionReference: reference, purpose })
  assert.ok(issued)
  return issued.grant
}

function verifyOwnerAssertion(headers: Headers, requiredScope: "learning:delete" | "learning:review") {
  const token = headers.get(OWNER_ASSERTION_HEADER)
  assert.ok(token, "owner assertion header is present")
  const claims = verifyOwnerSessionAssertion(token, {
    publicKeyPem,
    expectedKeyId: KEY_ID,
    expectedNonce: headers.get("x-fx1-nonce") ?? "",
    requiredScope,
    now: Date.now(),
  })
  assert.ok(claims, `owner assertion carries the ${requiredScope} scope`)
  return claims
}

function assertSignedRequest(input: { url: URL; init?: RequestInit }, method: "GET" | "POST" = "POST") {
  const headers = new Headers(input.init?.headers)
  const rawBody = Buffer.from(String(input.init?.body ?? ""), "utf8")
  const canonical = canonicalizeShadowcoreRequest({
    serviceId: "white-hacker",
    keyId: KEY_ID,
    method,
    originalUrl: input.url.pathname,
    timestamp: headers.get("x-fx1-timestamp") ?? "",
    nonce: headers.get("x-fx1-nonce") ?? "",
    rawBody,
  })
  assert.equal(verify(null, canonical, publicKey, Buffer.from(headers.get("x-fx1-signature") ?? "", "base64url")), true)
  return headers
}

const REVIEW_PERMISSIONS = ["service:verify", "service:status:read", "learning:read", "learning:write", "learning:review"]
const DELETE_PERMISSIONS = [...REVIEW_PERMISSIONS, "learning:delete"]

test("learning:delete is explicit-only: never default and never inferred from review", () => {
  assert.equal(DEFAULT_REQUESTED_PERMISSIONS.includes("learning:delete"), false)
  assert.deepEqual([...SHADOWCORE_EXPLICIT_ONLY_PERMISSIONS], ["learning:delete"])
  assert.equal((SHADOWCORE_REQUESTABLE_PERMISSIONS as readonly string[]).includes("learning:delete"), false)
  assert.equal((SHADOWCORE_SERVICE_PERMISSIONS as readonly string[]).includes("learning:delete"), true)
  assert.equal((SHADOWCORE_GRANTABLE_PERMISSIONS as readonly string[]).includes("learning:delete"), true)
  assert.equal((SHADOWCORE_MANDATORY_PERMISSIONS as readonly string[]).includes("learning:delete"), false)
  assert.equal((OWNER_SESSION_SCOPES as readonly string[]).includes("learning:delete"), true)

  const defaults = evaluateShadowcoreConfig({}, {})
  assert.equal(defaults.resolved.requestedPermissions.includes("learning:delete"), false)
  assert.equal(defaults.resolved.requestedPermissions.includes("learning:review"), true)

  // A saved list without learning:delete never gains it; an explicit list keeps it.
  const reviewOnly = pickPortalShadowcoreValues({ requestedPermissions: ["brain:query", "learning:review"] })
  assert.deepEqual(reviewOnly.requestedPermissions, ["brain:query", "learning:review"])
  const explicit = pickPortalShadowcoreValues({ requestedPermissions: ["learning:review", "learning:delete"] })
  assert.deepEqual(explicit.requestedPermissions, ["learning:review", "learning:delete"])

  assert.equal(describeLearningDeleteGrantChange([], ["learning:review"]), null)
  assert.equal(describeLearningDeleteGrantChange(["learning:review"], ["learning:review", "learning:delete"]), "granted")
  assert.equal(describeLearningDeleteGrantChange(["learning:delete", "learning:review"], ["learning:review"]), "revoked")
  assert.equal(describeLearningDeleteGrantChange(["learning:delete"], ["learning:delete"]), null)

  // Read, review and delete stay distinct scopes and endpoints.
  assert.equal(ownerScopeForEndpoint("learning/read"), "learning:read")
  assert.equal(ownerScopeForEndpoint("learning/records/review"), "learning:review")
  assert.equal(ownerScopeForEndpoint("learning/records/delete"), "learning:delete")
  assert.equal(LEARNING_DELETE_SCOPE, "learning:delete")
})

test("the delete call signs the exact SHADOWCORE PR #15 route with a learning:delete owner assertion", async () => {
  let captured: { url: URL; init?: RequestInit } | undefined
  const result = await callShadowcoreLearning("learning/records/delete", {
    accountId: ACCOUNT_ID,
    deviceId: DEVICE_ID,
    deviceToken: DEVICE_TOKEN,
    recordId: RECORD_ID,
  }, {
    env: CLIENT_ENV,
    ownerSession: OWNER_SESSION,
    nonceFactory: () => NONCE,
    fetcher: async (input, init) => {
      captured = { url: new URL(String(input)), init }
      return Response.json({ deleted: true })
    },
  })
  assert.equal(result.state, "response")
  assert.ok(captured)
  assert.equal(captured.url.origin, SHADOWCORE_ORIGIN)
  assert.equal(captured.url.pathname, `/api/integrations/white-hacker/v1/learning/records/${RECORD_ID}/delete`)
  const headers = assertSignedRequest(captured)
  const claims = verifyOwnerAssertion(headers, "learning:delete")
  assert.deepEqual(claims.scopes, ["learning:delete"])
  assert.equal(claims.scopes.includes("learning:review"), false)
  assert.equal(claims.accountId, ACCOUNT_ID)
  assert.equal(claims.deviceId, DEVICE_ID)
  assert.equal(claims.sessionRef, SESSION_REF)
  const body = JSON.parse(String(captured.init?.body)) as Record<string, unknown>
  assert.equal(body.accountId, ACCOUNT_ID)
  assert.equal(body.deviceId, DEVICE_ID)
  assert.equal(body.deviceToken, DEVICE_TOKEN)

  // Malformed record IDs never produce a signed request.
  let called = false
  const invalid = await callShadowcoreLearning("learning/records/delete", { recordId: "../escape" }, {
    env: CLIENT_ENV,
    ownerSession: OWNER_SESSION,
    fetcher: async () => {
      called = true
      return Response.json({ deleted: true })
    },
  })
  assert.equal(invalid.state, "invalid_request")
  assert.equal(called, false)
})

test("explicit learning:delete grant deletes the record with required intent and result audits", async () => {
  const audits: Array<{ actor: string; outcome: string; detail: Record<string, unknown> }> = []
  const deletedWith: Array<unknown> = []
  const result = await executeLearningRecordDelete({
    ownerEmail: ADMIN_EMAIL,
    recordId: RECORD_ID,
    verifyHeart: async () => ({ ok: true, ownerSession: OWNER_SESSION, permissions: DELETE_PERMISSIONS }),
    deleteRecord: async (ownerSession) => {
      deletedWith.push(ownerSession)
      return { state: "response", payload: { deleted: true }, status: 200 }
    },
    recordAudit: async (event) => {
      audits.push(event)
    },
  })
  assert.equal(result.status, 200)
  assert.equal(result.body.ok, true)
  assert.equal(result.body.deleted, true)
  assert.equal(result.body.recordId, RECORD_ID)
  assert.equal(result.body.scope, "learning:delete")
  assert.equal(result.body.auditRecorded, true)
  assert.deepEqual(deletedWith, [OWNER_SESSION])
  assert.deepEqual(audits.map((event) => event.outcome), ["intent", "deleted"])
  assert.equal(audits[0]?.detail.scope, "learning:delete")
  assert.equal(audits[0]?.detail.recordId, RECORD_ID)
  assert.equal(audits[0]?.detail.sessionReference, SESSION_REF)
})

test("learning:review alone cannot delete: a missing learning:delete grant fails closed before any delete request", async () => {
  const audits: Array<{ outcome: string; detail: Record<string, unknown> }> = []
  let deleteCalls = 0
  const result = await executeLearningRecordDelete({
    ownerEmail: ADMIN_EMAIL,
    recordId: RECORD_ID,
    verifyHeart: async () => ({ ok: true, ownerSession: OWNER_SESSION, permissions: REVIEW_PERMISSIONS }),
    deleteRecord: async () => {
      deleteCalls += 1
      return { state: "response", payload: { deleted: true }, status: 200 }
    },
    recordAudit: async (event) => {
      audits.push(event)
    },
  })
  assert.equal(result.status, 403)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.state, "permission_denied")
  assert.equal(result.body.requiredScope, "learning:delete")
  assert.equal(deleteCalls, 0)
  assert.equal(audits[0]?.outcome, "denied:learning_delete_not_granted")
  assert.deepEqual(audits[0]?.detail.grantedLearningScopes, ["learning:read", "learning:write", "learning:review"])
})

test("a revoked grant (HEART denies the learning:delete scope) fails closed without deleting", async () => {
  const audits: Array<{ outcome: string; detail: Record<string, unknown> }> = []
  let deleteCalls = 0
  const result = await executeLearningRecordDelete({
    ownerEmail: ADMIN_EMAIL,
    recordId: RECORD_ID,
    verifyHeart: async () => ({
      ok: false,
      status: 403,
      state: "permission_denied",
      error: "SHADOWCORE HEART denied the required owner permission.",
    }),
    deleteRecord: async () => {
      deleteCalls += 1
      return { state: "response", payload: { deleted: true }, status: 200 }
    },
    recordAudit: async (event) => {
      audits.push(event)
    },
  })
  assert.equal(result.status, 403)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.requiredScope, "learning:delete")
  assert.equal(deleteCalls, 0)
  assert.equal(audits[0]?.outcome, "heart_failed:permission_denied")
})

test("a grant revoked between HEART verification and the delete call is reported as denied, never as deleted", async () => {
  const audits: Array<{ outcome: string; detail: Record<string, unknown> }> = []
  const result = await executeLearningRecordDelete({
    ownerEmail: ADMIN_EMAIL,
    recordId: RECORD_ID,
    verifyHeart: async () => ({ ok: true, ownerSession: OWNER_SESSION, permissions: DELETE_PERMISSIONS }),
    deleteRecord: async () => ({ state: "permission_denied" }),
    recordAudit: async (event) => {
      audits.push(event)
    },
  })
  assert.equal(result.status, 403)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.state, "permission_denied")
  assert.equal("deleted" in result.body, false)
  assert.deepEqual(audits.map((event) => event.outcome), ["intent", "delete_failed:permission_denied"])
})

test("an unavailable audit store blocks the irreversible deletion (fail closed)", async () => {
  let deleteCalls = 0
  const result = await executeLearningRecordDelete({
    ownerEmail: ADMIN_EMAIL,
    recordId: RECORD_ID,
    verifyHeart: async () => ({ ok: true, ownerSession: OWNER_SESSION, permissions: DELETE_PERMISSIONS }),
    deleteRecord: async () => {
      deleteCalls += 1
      return { state: "response", payload: { deleted: true }, status: 200 }
    },
    recordAudit: async () => {
      throw new Error("database unavailable")
    },
  })
  assert.equal(result.status, 503)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.state, "audit_unavailable")
  assert.equal(deleteCalls, 0)
})

test("DELETE /api/learning/:recordId rejects anonymous and cross-origin callers before any SHADOWCORE request", async () => {
  let fetchCalls = 0
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => {
    fetchCalls += 1
    return Response.json({})
  }
  try {
    const anonymous = await deleteLearningRecord(deleteRequest(RECORD_ID), {
      params: Promise.resolve({ recordId: RECORD_ID }),
    })
    assert.equal(anonymous.status, 401)

    const token = await ownerSessionToken()
    const crossOrigin = await deleteLearningRecord(
      deleteRequest(RECORD_ID, { cookie: `${ADMIN_COOKIE}=${token}`, origin: "https://attacker.example" }),
      { params: Promise.resolve({ recordId: RECORD_ID }) },
    )
    assert.equal(crossOrigin.status, 403)
    assert.equal(fetchCalls, 0)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("DELETE /api/learning/:recordId requires fresh owner authorization bound to learning:record_delete", async () => {
  let fetchCalls = 0
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => {
    fetchCalls += 1
    return Response.json({})
  }
  try {
    const token = await ownerSessionToken()
    const cookie = `${ADMIN_COOKIE}=${token}`
    const missing = await deleteLearningRecord(deleteRequest(RECORD_ID, { cookie }), {
      params: Promise.resolve({ recordId: RECORD_ID }),
    })
    assert.equal(missing.status, 403)
    assert.equal(missing.headers.get("x-fx1-reauth-required"), "learning:record_delete")
    assert.equal((await missing.json()).reauthRequired, true)

    const details = await getAdminSessionDetails(token)
    assert.ok(details)
    const wrongPurpose = issueOwnerFreshAuthGrant({
      sessionReference: details.reference,
      purpose: "shadowcore:delete_permission",
    })
    assert.ok(wrongPurpose)
    const wrong = await deleteLearningRecord(deleteRequest(RECORD_ID, { cookie, grant: wrongPurpose.grant }), {
      params: Promise.resolve({ recordId: RECORD_ID }),
    })
    assert.equal(wrong.status, 403)

    const malformed = await deleteLearningRecord(deleteRequest("not-a-record", { cookie }), {
      params: Promise.resolve({ recordId: "not-a-record" }),
    })
    assert.equal(malformed.status, 400)
    assert.equal(fetchCalls, 0)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("DELETE /api/learning/:recordId fails closed when HEART confirms only learning:review", async () => {
  const { cookie, reference } = await ownerSession()
  const grant = grantFor(reference, "learning:record_delete")
  const originalFetch = globalThis.fetch
  const calls: Array<{ url: URL; init?: RequestInit }> = []
  globalThis.fetch = async (input, init) => {
    const url = new URL(String(input))
    calls.push({ url, init })
    if (url.pathname.endsWith("/auth/verify")) {
      return Response.json({
        authenticated: true,
        serviceId: "white-hacker",
        keyId: KEY_ID,
        permissions: REVIEW_PERMISSIONS,
      })
    }
    return Response.json({ deleted: true })
  }
  try {
    const response = await deleteLearningRecord(deleteRequest(RECORD_ID, { cookie, grant }), {
      params: Promise.resolve({ recordId: RECORD_ID }),
    })
    assert.equal(response.status, 403)
    const body = await response.json() as Record<string, unknown>
    assert.equal(body.ok, false)
    assert.equal(body.heart, "permission_denied")
    assert.equal(body.requiredScope, "learning:delete")
    // Only HEART /auth/verify was called; no delete request was ever signed.
    assert.equal(calls.length, 1)
    assert.equal(calls[0]?.url.pathname, "/api/integrations/white-hacker/v1/auth/verify")
    const headers = assertSignedRequest({ url: calls[0]!.url, init: calls[0]!.init }, "GET")
    const claims = verifyOwnerAssertion(headers, "learning:delete")
    assert.deepEqual(claims.scopes, ["learning:delete"])
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("DELETE /api/learning/:recordId does not send the delete request when the intent audit cannot be stored", async () => {
  const { cookie, reference } = await ownerSession()
  const grant = grantFor(reference, "learning:record_delete")
  const originalFetch = globalThis.fetch
  const calls: URL[] = []
  globalThis.fetch = async (input) => {
    const url = new URL(String(input))
    calls.push(url)
    if (url.pathname.endsWith("/auth/verify")) {
      return Response.json({
        authenticated: true,
        serviceId: "white-hacker",
        keyId: KEY_ID,
        permissions: DELETE_PERMISSIONS,
      })
    }
    return Response.json({ deleted: true })
  }
  try {
    const response = await deleteLearningRecord(deleteRequest(RECORD_ID, { cookie, grant }), {
      params: Promise.resolve({ recordId: RECORD_ID }),
    })
    assert.equal(response.status, 503)
    const body = await response.json() as Record<string, unknown>
    assert.equal(body.state, "audit_unavailable")
    assert.equal(calls.some((url) => url.pathname.includes("/delete")), false)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("GET /api/learning reports learning:delete permission status separately from review", async () => {
  const token = await ownerSessionToken()
  const cookie = `${ADMIN_COOKIE}=${token}`
  const originalFetch = globalThis.fetch
  try {
    let granted = false
    globalThis.fetch = async (input) => {
      const url = new URL(String(input))
      if (url.pathname.endsWith("/auth/verify")) {
        return Response.json({
          authenticated: true,
          serviceId: "white-hacker",
          keyId: KEY_ID,
          permissions: granted ? DELETE_PERMISSIONS : REVIEW_PERMISSIONS,
        })
      }
      if (url.pathname.endsWith("/learning/read")) {
        return Response.json({ records: [], devices: [], events: [], metrics: {} })
      }
      return new Response(null, { status: 404 })
    }
    const readRequest = () => new NextRequest(`${APP_ORIGIN}/api/learning`, { headers: { origin: APP_ORIGIN, cookie } })

    const withoutDelete = await getLearning(readRequest())
    assert.equal(withoutDelete.status, 200)
    const withoutDeleteBody = await withoutDelete.json() as { authorization?: { learningDelete?: { servicePermissionGranted?: boolean } } }
    assert.equal(withoutDeleteBody.authorization?.learningDelete?.servicePermissionGranted, false)

    granted = true
    const withDelete = await getLearning(readRequest())
    const withDeleteBody = await withDelete.json() as { authorization?: { learningDelete?: { servicePermissionGranted?: boolean } } }
    assert.equal(withDeleteBody.authorization?.learningDelete?.servicePermissionGranted, true)
  } finally {
    globalThis.fetch = originalFetch
  }
})

const PORTAL_BASE = {
  origin: "https://portal.shadowcore.example.test",
  keyId: KEY_ID,
  privateKey: privateKeyPem,
  deviceId: DEVICE_ID,
  deviceToken: DEVICE_TOKEN,
  accountId: ACCOUNT_ID,
}
const WITHOUT_DELETE = ["brain:query", "learning:read", "learning:review"]
const WITH_DELETE = [...WITHOUT_DELETE, "learning:delete"]

test("owner grant workflow: learning:delete requires fresh authorization to grant or revoke", async () => {
  await deletePortalShadowcoreConfig()
  resetShadowcorePortalConfigCache()
  const { cookie, reference } = await ownerSession()

  const initial = await getConfig(configRequest("GET", { cookie }))
  const initialBody = await initial.json() as {
    requestedPermissions: string[]
    explicitOnlyPermissions: string[]
    permissionCatalog: Array<{ id: string; access: string; explicitOnly: boolean; irreversible: boolean }>
  }
  assert.equal(initial.status, 200)
  assert.equal(initialBody.requestedPermissions.includes("learning:delete"), false)
  assert.deepEqual(initialBody.explicitOnlyPermissions, ["learning:delete"])
  const deleteDescriptor = initialBody.permissionCatalog.find((entry) => entry.id === "learning:delete")
  assert.equal(deleteDescriptor?.access, "delete")
  assert.equal(deleteDescriptor?.explicitOnly, true)
  assert.equal(deleteDescriptor?.irreversible, true)
  assert.equal(initialBody.permissionCatalog.find((entry) => entry.id === "learning:review")?.explicitOnly, false)

  const baseline = await saveConfig(configRequest("POST", {
    cookie,
    body: { ...PORTAL_BASE, requestedPermissions: WITHOUT_DELETE },
  }))
  assert.equal(baseline.status, 200)
  assert.equal((await baseline.json() as { requestedPermissions: string[] }).requestedPermissions.includes("learning:delete"), false)

  // Grant without fresh authorization is refused and nothing is stored.
  const refusedGrant = await saveConfig(configRequest("POST", { cookie, body: { requestedPermissions: WITH_DELETE } }))
  assert.equal(refusedGrant.status, 403)
  assert.equal(refusedGrant.headers.get("x-fx1-reauth-required"), "shadowcore:delete_permission")
  const afterRefusedGrant = await getConfig(configRequest("GET", { cookie }))
  assert.equal((await afterRefusedGrant.json() as { requestedPermissions: string[] }).requestedPermissions.includes("learning:delete"), false)

  // A grant minted for another purpose cannot authorize the delete permission change.
  const wrongGrant = await saveConfig(configRequest("POST", {
    cookie,
    body: { requestedPermissions: WITH_DELETE },
    headers: { [OWNER_REAUTH_HEADER]: grantFor(reference, "engine:config_write") },
  }))
  assert.equal(wrongGrant.status, 403)

  // Explicit owner grant with fresh authorization succeeds.
  const granted = await saveConfig(configRequest("POST", {
    cookie,
    body: { requestedPermissions: WITH_DELETE },
    headers: { [OWNER_REAUTH_HEADER]: grantFor(reference, "shadowcore:delete_permission") },
  }))
  assert.equal(granted.status, 200)
  assert.equal((await granted.json() as { requestedPermissions: string[] }).requestedPermissions.includes("learning:delete"), true)

  // Keeping the permission listed in a later save does not require the delete grant again.
  const kept = await saveConfig(configRequest("POST", {
    cookie,
    body: { requestedPermissions: WITH_DELETE, allowInsecureLocalDev: false },
  }))
  assert.equal(kept.status, 200)
  assert.equal((await kept.json() as { requestedPermissions: string[] }).requestedPermissions.includes("learning:delete"), true)

  // Revoking without fresh authorization is refused; the grant stays stored.
  const refusedRevoke = await saveConfig(configRequest("POST", { cookie, body: { requestedPermissions: WITHOUT_DELETE } }))
  assert.equal(refusedRevoke.status, 403)
  assert.equal(refusedRevoke.headers.get("x-fx1-reauth-required"), "shadowcore:delete_permission")
  const afterRefusedRevoke = await getConfig(configRequest("GET", { cookie }))
  assert.equal((await afterRefusedRevoke.json() as { requestedPermissions: string[] }).requestedPermissions.includes("learning:delete"), true)

  const revoked = await saveConfig(configRequest("POST", {
    cookie,
    body: { requestedPermissions: WITHOUT_DELETE },
    headers: { [OWNER_REAUTH_HEADER]: grantFor(reference, "shadowcore:delete_permission") },
  }))
  assert.equal(revoked.status, 200)
  assert.equal((await revoked.json() as { requestedPermissions: string[] }).requestedPermissions.includes("learning:delete"), false)
})

test("clearing the portal configuration revokes a stored learning:delete request only with fresh authorization", async () => {
  await deletePortalShadowcoreConfig()
  resetShadowcorePortalConfigCache()
  const { cookie, reference } = await ownerSession()
  const baseline = await saveConfig(configRequest("POST", {
    cookie,
    body: { ...PORTAL_BASE, requestedPermissions: WITHOUT_DELETE },
  }))
  assert.equal(baseline.status, 200)

  const granted = await saveConfig(configRequest("POST", {
    cookie,
    body: { requestedPermissions: WITH_DELETE },
    headers: { [OWNER_REAUTH_HEADER]: grantFor(reference, "shadowcore:delete_permission") },
  }))
  assert.equal(granted.status, 200)

  const refusedClear = await clearConfig(configRequest("DELETE", { cookie }))
  assert.equal(refusedClear.status, 403)
  assert.equal(refusedClear.headers.get("x-fx1-reauth-required"), "shadowcore:delete_permission")
  const stillStored = await getConfig(configRequest("GET", { cookie }))
  const stillStoredBody = await stillStored.json() as { requestedPermissions: string[]; portalStore: { configured: boolean } }
  assert.equal(stillStoredBody.portalStore.configured, true)
  assert.equal(stillStoredBody.requestedPermissions.includes("learning:delete"), true)

  const cleared = await clearConfig(configRequest("DELETE", {
    cookie,
    headers: { [OWNER_REAUTH_HEADER]: grantFor(reference, "shadowcore:delete_permission") },
  }))
  assert.equal(cleared.status, 200)
  const clearedBody = await cleared.json() as { requestedPermissions: string[]; portalStore: { configured: boolean } }
  assert.equal(clearedBody.portalStore.configured, false)
  assert.equal(clearedBody.requestedPermissions.includes("learning:delete"), false)
})

test("the reauth header can carry one fresh grant per gated purpose", () => {
  const env = { FX1_SESSION_SECRET: SESSION_SECRET }
  const engine = issueOwnerFreshAuthGrant({ sessionReference: SESSION_REF, purpose: "engine:config_write" }, { env })
  const permission = issueOwnerFreshAuthGrant({ sessionReference: SESSION_REF, purpose: "shadowcore:delete_permission" }, { env })
  assert.ok(engine)
  assert.ok(permission)
  const combined = `${engine.grant},${permission.grant}`
  assert.ok(verifyOwnerFreshAuthGrant(combined, { sessionReference: SESSION_REF, purpose: "engine:config_write", env }))
  assert.ok(verifyOwnerFreshAuthGrant(combined, { sessionReference: SESSION_REF, purpose: "shadowcore:delete_permission", env }))
  assert.equal(verifyOwnerFreshAuthGrant(combined, { sessionReference: SESSION_REF, purpose: "learning:record_delete", env }), null)
  assert.equal(
    verifyOwnerFreshAuthGrant(`${engine.grant},forged.${permission.grant}`, {
      sessionReference: SESSION_REF,
      purpose: "shadowcore:delete_permission",
      env,
    }),
    null,
  )
  // A single grant still works exactly as before.
  assert.ok(verifyOwnerFreshAuthGrant(permission.grant, {
    sessionReference: SESSION_REF,
    purpose: "shadowcore:delete_permission",
    env,
  }))
})
