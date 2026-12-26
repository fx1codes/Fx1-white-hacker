import assert from "node:assert/strict"
import test from "node:test"
import { generateKeyPairSync } from "node:crypto"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { createAdminSession, getAdminSessionDetails } from "../lib/admin-session.ts"
import { issueOwnerFreshAuthGrant } from "../lib/owner-fresh-auth.ts"
import { OWNER_REAUTH_HEADER } from "../lib/owner-fresh-auth-shared.ts"
import {
  closeShadowcoreConfigStore,
  deletePortalShadowcoreConfig,
  resetShadowcorePortalConfigCache,
} from "../lib/shadowcore-config-store.ts"
import { diagnoseShadowcore } from "../lib/shadowcore-client.ts"
import { DELETE as deleteConfig, GET as getConfig, POST as saveConfig } from "../app/api/shadowcore/config/route.ts"

const TEST_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
const TEST_ADMIN_EMAIL = "fx1faucet@gmail.com"
const KEY_ID = "white-hacker-portal-test"
const DEVICE_ID = "8f8f2d3a-4b6a-4f2b-9a6d-2a7e6f0c1b2d"
const DEVICE_TOKEN = "B".repeat(43)
const ACCOUNT_ID = `fx1_${"d".repeat(64)}`
const NOW = Date.parse("2026-12-25T10:00:00.000Z")
const { privateKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()

const ORIGINAL_ENV: Record<string, string | undefined> = {}
const MANAGED_KEYS = [
  "FX1_SESSION_SECRET",
  "FX1_ADMIN_EMAIL",
  "SHADOWCORE_ORIGIN",
  "SHADOWCORE_SERVICE_KEY_ID",
  "SHADOWCORE_SERVICE_PRIVATE_KEY",
  "SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV",
  "FX1_DEVICE_ID",
  "FX1_DEVICE_TOKEN",
  "FX1_ACCOUNT_ID",
  "FX1_ENGINE_URL",
  "FX1_ENGINE_TRUSTED_ORIGINS",
  "FX1_LOCAL_API_TOKEN",
]
for (const key of MANAGED_KEYS) ORIGINAL_ENV[key] = process.env[key]

test.afterEach(async () => {
  await deletePortalShadowcoreConfig()
  resetShadowcorePortalConfigCache()
  closeShadowcoreConfigStore()
  for (const key of MANAGED_KEYS) {
    if (ORIGINAL_ENV[key] === undefined) delete process.env[key]
    else process.env[key] = ORIGINAL_ENV[key]
  }
})

function configureEnv() {
  process.env.FX1_SESSION_SECRET = TEST_SESSION_SECRET
  process.env.FX1_ADMIN_EMAIL = TEST_ADMIN_EMAIL
  for (const key of ["SHADOWCORE_ORIGIN", "SHADOWCORE_SERVICE_KEY_ID", "SHADOWCORE_SERVICE_PRIVATE_KEY", "FX1_DEVICE_ID", "FX1_DEVICE_TOKEN", "FX1_ACCOUNT_ID"]) {
    delete process.env[key]
  }
}

function request(method: string, options: { body?: unknown; cookie?: string; origin?: string; headers?: Record<string, string> } = {}) {
  const headers = new Headers({ origin: options.origin ?? "http://localhost:3000" })
  if (options.cookie) headers.set("cookie", options.cookie)
  if (options.body !== undefined) headers.set("content-type", "application/json")
  for (const [name, value] of Object.entries(options.headers ?? {})) headers.set(name, value)
  return new NextRequest("http://localhost:3000/api/shadowcore/config", {
    method,
    headers,
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
  })
}

async function adminToken() {
  return createAdminSession(TEST_ADMIN_EMAIL)
}

async function adminCookie() {
  return `fx1_admin_session=${await adminToken()}`
}

async function engineFreshAuth() {
  const token = await adminToken()
  const details = await getAdminSessionDetails(token)
  assert.ok(details)
  const issued = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "engine:config_write" })
  assert.ok(issued)
  return { token, cookie: `fx1_admin_session=${token}`, grant: issued.grant }
}

const portalPayload = {
  origin: "https://portal.shadowcore.example.test",
  keyId: KEY_ID,
  privateKey: privateKeyPem,
  deviceId: DEVICE_ID,
  deviceToken: DEVICE_TOKEN,
  accountId: ACCOUNT_ID,
  requestedPermissions: ["brain:query", "learning:read"],
}

test("portal configuration requires an authenticated owner and a trusted origin", async () => {
  configureEnv()
  const anonymous = await getConfig(request("GET"))
  assert.equal(anonymous.status, 401)

  const cookie = await adminCookie()
  const crossOrigin = await saveConfig(request("POST", { body: portalPayload, cookie, origin: "https://attacker.example" }))
  assert.equal(crossOrigin.status, 403)
  const crossOriginDelete = await deleteConfig(request("DELETE", { cookie, origin: "https://attacker.example" }))
  assert.equal(crossOriginDelete.status, 403)
})

test("saved portal credentials are encrypted, never echoed, and drive the signed client", async () => {
  configureEnv()
  const cookie = await adminCookie()

  const initial = await getConfig(request("GET", { cookie }))
  const initialBody = await initial.json()
  assert.equal(initial.status, 200)
  assert.equal(initialBody.serviceChannel.configured, false)
  assert.equal(initialBody.portalStore.configured, false)

  const saved = await saveConfig(request("POST", { body: portalPayload, cookie }))
  const savedText = await saved.text()
  assert.equal(saved.status, 200, savedText)
  const privateKeyBody = privateKeyPem.split("\n")[1]
  assert.equal(savedText.includes(privateKeyBody), false)
  assert.equal(savedText.includes(DEVICE_TOKEN), false)
  const savedBody = JSON.parse(savedText)
  assert.equal(savedBody.serviceChannel.configured, true)
  assert.equal(savedBody.deviceCredential.valid, true)
  assert.equal(savedBody.portalStore.configured, true)
  assert.equal(savedBody.portalStore.updatedBy, TEST_ADMIN_EMAIL)
  assert.equal(savedBody.publicKeyPem.startsWith("-----BEGIN PUBLIC KEY-----"), true)
  assert.equal(savedBody.checks.every((check: { valid: boolean }) => check.valid), true)
  assert.equal(savedBody.checks.find((check: { field: string }) => check.field === "origin").source, "portal")
  assert.equal(savedBody.checks.find((check: { field: string }) => check.field === "privateKey").secret, true)
  assert.deepEqual(savedBody.requestedPermissions, ["brain:query", "learning:read"])

  // With no SHADOWCORE_* environment variables, the signed client must use the portal store.
  const signedCalls: string[] = []
  const fetcher: typeof fetch = async (input, init) => {
    const url = new URL(String(input))
    signedCalls.push(url.pathname)
    const headers = init?.headers as Record<string, string>
    assert.equal(headers["X-FX1-Service-ID"], "white-hacker")
    assert.equal(headers["X-FX1-Key-ID"], KEY_ID)
    assert.match(headers["X-FX1-Signature"], /^[A-Za-z0-9_-]{64,}$/)
    if (url.pathname.endsWith("/auth/verify")) {
      return Response.json({ authenticated: true, serviceId: "white-hacker", keyId: KEY_ID, permissions: ["service:verify", "service:status:read", "brain:query"] })
    }
    if (url.pathname.endsWith("/status")) {
      return Response.json({ serviceId: "white-hacker", status: "available", checkedAt: new Date(NOW - 2_000).toISOString() })
    }
    if (url.pathname.endsWith("/learning/status")) {
      return Response.json({ serviceId: "white-hacker", learningStorage: "ready", checkedAt: new Date(NOW - 1_000).toISOString() })
    }
    if (url.pathname.endsWith("/capabilities")) {
      return Response.json({
        apiVersion: "v1",
        engine: "SHADOWCORE",
        capabilities: {
          conversation: { endpoint: "/api/integrations/white-hacker/v1/brain/query", streaming: false },
          reasoning: ["provider-routing"],
          providers: ["deterministic"],
          memory: ["account-scoped-approved-knowledge"],
        },
        unavailable: ["vision-api"],
      })
    }
    return new Response(null, { status: 404 })
  }
  const diagnostics = await diagnoseShadowcore({ fetcher, now: () => NOW })
  assert.equal(diagnostics.overall, "verified")
  assert.equal(diagnostics.verify.state, "verified")
  assert.equal(diagnostics.learning.state, "verified")
  assert.equal(diagnostics.capabilities.state, "verified")
  assert.equal(diagnostics.deviceCredential.valid, true)
  assert.deepEqual(diagnostics.permissionCoverage.requested, ["service:verify", "service:status:read", "brain:query", "learning:read"])
  assert.deepEqual(diagnostics.permissionCoverage.missing, ["learning:read"])
  assert.deepEqual(signedCalls.map((path) => path.split("/").at(-1)), ["verify", "status", "status", "capabilities"])
  assert.equal(JSON.stringify(diagnostics).includes(privateKeyPem), false)
  assert.equal(JSON.stringify(diagnostics).includes(DEVICE_TOKEN), false)

  // Blank secret input keeps the stored value; clearFields removes it explicitly.
  const kept = await saveConfig(request("POST", { body: { deviceToken: "", keyId: KEY_ID }, cookie }))
  const keptBody = await kept.json()
  assert.equal(kept.status, 200)
  assert.equal(keptBody.deviceCredential.valid, true)

  const clearedField = await saveConfig(request("POST", { body: { clearFields: ["deviceToken"] }, cookie }))
  const clearedFieldBody = await clearedField.json()
  assert.equal(clearedField.status, 200)
  assert.equal(clearedFieldBody.deviceCredential.valid, false)
  assert.equal(clearedFieldBody.deviceCredential.configured, false)

  const cleared = await deleteConfig(request("DELETE", { cookie }))
  const clearedBody = await cleared.json()
  assert.equal(cleared.status, 200)
  assert.equal(clearedBody.serviceChannel.configured, false)
  assert.equal(clearedBody.portalStore.configured, false)

  const afterClear = await diagnoseShadowcore({ fetcher: async () => { throw new Error("must not call SHADOWCORE without configuration") } })
  assert.equal(afterClear.overall, "not_configured")
})

test("engine URL and token changes require fresh owner authorization", async () => {
  configureEnv()
  const { token, cookie, grant } = await engineFreshAuth()

  const deniedUrl = await saveConfig(request("POST", { body: { engineUrl: "http://127.0.0.1:8765" }, cookie }))
  assert.equal(deniedUrl.status, 403)
  assert.equal(deniedUrl.headers.get("x-fx1-reauth-required"), "engine:config_write")
  const deniedBody = await deniedUrl.json()
  assert.equal(deniedBody.reauthRequired, true)
  assert.equal(deniedBody.purpose, "engine:config_write")
  const untouched = await getConfig(request("GET", { cookie }))
  const untouchedBody = await untouched.json()
  assert.equal(untouchedBody.portalStore.configured, false)

  // A fresh grant minted for another purpose cannot authorize an engine change.
  const details = await getAdminSessionDetails(token)
  assert.ok(details)
  const wrongPurpose = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "device:revoke" })
  assert.ok(wrongPurpose)
  const wrongGrant = await saveConfig(request("POST", {
    body: { engineUrl: "http://127.0.0.1:8765" },
    cookie,
    headers: { [OWNER_REAUTH_HEADER]: wrongPurpose.grant },
  }))
  assert.equal(wrongGrant.status, 403)

  const saved = await saveConfig(request("POST", {
    body: { engineUrl: "http://127.0.0.1:8765", localEngineToken: "local-engine-token-123456" },
    cookie,
    headers: { [OWNER_REAUTH_HEADER]: grant },
  }))
  const savedText = await saved.text()
  assert.equal(saved.status, 200, savedText)
  assert.equal(savedText.includes("local-engine-token-123456"), false)
  const savedBody = JSON.parse(savedText)
  assert.equal(savedBody.checks.find((check: { field: string }) => check.field === "engineUrl").source, "portal")
  assert.equal(savedBody.checks.find((check: { field: string }) => check.field === "engineUrl").valid, true)
  assert.equal(savedBody.checks.find((check: { field: string }) => check.field === "localEngineToken").source, "portal")

  // Clearing the portal store removes the engine URL/token, so it needs the same fresh grant.
  const deniedDelete = await deleteConfig(request("DELETE", { cookie }))
  assert.equal(deniedDelete.status, 403)
  assert.equal(deniedDelete.headers.get("x-fx1-reauth-required"), "engine:config_write")
  const allowedDelete = await deleteConfig(request("DELETE", {
    cookie,
    headers: { [OWNER_REAUTH_HEADER]: grant },
  }))
  assert.equal(allowedDelete.status, 200)
  const clearedBody = await allowedDelete.json()
  assert.equal(clearedBody.portalStore.configured, false)
})

test("portal-saved engine URLs are validated against the trusted-origin allowlist", async () => {
  configureEnv()
  process.env.FX1_ENGINE_TRUSTED_ORIGINS = "https://engine.example.test"
  const { cookie, grant } = await engineFreshAuth()

  const rejected = await saveConfig(request("POST", {
    body: { engineUrl: "https://attacker.example.test" },
    cookie,
    headers: { [OWNER_REAUTH_HEADER]: grant },
  }))
  assert.equal(rejected.status, 400)
  const rejectedBody = await rejected.json()
  assert.equal(rejectedBody.fields.some((entry: { field: string }) => entry.field === "engineUrl"), true)

  const allowed = await saveConfig(request("POST", {
    body: { engineUrl: "https://engine.example.test" },
    cookie,
    headers: { [OWNER_REAUTH_HEADER]: grant },
  }))
  assert.equal(allowed.status, 200)
  const allowedBody = await allowed.json()
  assert.equal(allowedBody.checks.find((check: { field: string }) => check.field === "engineUrl").valid, true)
  assert.equal(allowedBody.checks.find((check: { field: string }) => check.field === "engineUrl").source, "portal")
})

test("invalid portal values are rejected with field issues and no value echo", async () => {
  configureEnv()
  const cookie = await adminCookie()

  const secretLookingValue = "server-secret-value-that-is-not-a-key"
  const invalidKey = await saveConfig(request("POST", {
    body: { ...portalPayload, privateKey: secretLookingValue },
    cookie,
  }))
  const invalidKeyText = await invalidKey.text()
  assert.equal(invalidKey.status, 400)
  assert.equal(invalidKeyText.includes(secretLookingValue), false)
  const invalidKeyBody = JSON.parse(invalidKeyText)
  assert.equal(invalidKeyBody.fields.some((entry: { field: string }) => entry.field === "privateKey"), true)

  const invalidOrigin = await saveConfig(request("POST", {
    body: { ...portalPayload, origin: "http://shadowcore.example.test" },
    cookie,
  }))
  assert.equal(invalidOrigin.status, 400)

  const invalidDevice = await saveConfig(request("POST", {
    body: { ...portalPayload, deviceId: "not-a-uuid" },
    cookie,
  }))
  assert.equal(invalidDevice.status, 400)

  const afterRejected = await getConfig(request("GET", { cookie }))
  const afterRejectedBody = await afterRejected.json()
  assert.equal(afterRejectedBody.portalStore.configured, false)
})
