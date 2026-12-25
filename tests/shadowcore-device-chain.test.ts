import test from "node:test"
import assert from "node:assert/strict"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import {
  DEVICE_CHAIN_ORDER,
  DEVICE_SHADOWCORE_CAPABILITY_IDS,
  createChainSteps,
  evaluateDeviceCapabilityAuthorization,
  isDeviceShadowcoreCapability,
  sessionStillAuthorized,
  shadowcoreScopeForDeviceCapability,
  updateChainStep,
  type DeviceChainDevice,
} from "../lib/shadowcore-device-chain.ts"
import { ADMIN_COOKIE, createAdminSession, hashAdminPassword } from "../lib/admin-session.ts"
import { POST as capabilityPost } from "../app/api/devices/[id]/capabilities/route.ts"
import { GET as ownerControlGet } from "../app/api/owner/control/route.ts"
import { GET as overviewGet } from "../app/api/overview/route.ts"

const ORIGIN = "https://fx1.example"
const OWNER_EMAIL = "owner@white-hacker.example.test"
const OWNER_PASSWORD = "owner-test-password-12345"
const DEVICE_ID = "44444444-4444-4444-8444-444444444444"
const NOW = Date.parse("2026-12-25T10:00:00.000Z")

process.env.FX1_ADMIN_EMAIL = OWNER_EMAIL
process.env.FX1_ADMIN_PASSWORD_HASH = hashAdminPassword(OWNER_PASSWORD)
delete process.env.FX1_ADMIN_PASSWORD
process.env.FX1_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
process.env.FX1_APP_ORIGIN = ORIGIN
for (const name of ["SHADOWCORE_ORIGIN", "SHADOWCORE_SERVICE_KEY_ID", "SHADOWCORE_SERVICE_PRIVATE_KEY", "FX1_DEVICE_ID", "FX1_DEVICE_TOKEN", "FX1_ACCOUNT_ID"]) {
  delete process.env[name]
}

function device(overrides: Partial<DeviceChainDevice> = {}): DeviceChainDevice {
  return {
    id: DEVICE_ID,
    ownerEmail: OWNER_EMAIL,
    name: "itel Android phone",
    platform: "android",
    platformDetail: "Android smartphone",
    status: "authorized",
    permissionProfile: "standard",
    revokedAt: null,
    ...overrides,
  }
}

test("device capabilities map to their SHADOWCORE owner scopes", () => {
  assert.deepEqual(DEVICE_SHADOWCORE_CAPABILITY_IDS, ["brain:query", "learning:read"])
  assert.equal(shadowcoreScopeForDeviceCapability("brain:query"), "brain:query")
  assert.equal(shadowcoreScopeForDeviceCapability("learning:read"), "learning:read")
  assert.equal(isDeviceShadowcoreCapability("devices:manage"), false)
  assert.equal(isDeviceShadowcoreCapability("shell"), false)
})

test("device/account permission verification denies revoked, cross-account and under-permissioned devices", () => {
  const allowed = evaluateDeviceCapabilityAuthorization({ ownerEmail: OWNER_EMAIL, device: device(), capability: "brain:query" })
  assert.equal(allowed.allowed, true)
  if (allowed.allowed) {
    assert.equal(allowed.scope, "brain:query")
    assert.equal(allowed.deviceId, DEVICE_ID)
    assert.equal(allowed.profile, "standard")
  }

  const cases: Array<[Partial<DeviceChainDevice> | null, string]> = [
    [null, "device_not_found"],
    [{ ownerEmail: "someone-else@white-hacker.example.test" }, "cross_account"],
    [{ status: "revoked" }, "device_revoked"],
    [{ revokedAt: new Date(NOW).toISOString() }, "device_revoked"],
    [{ status: "paired" }, "device_not_authorized"],
    [{ permissionProfile: "monitor" }, "permission_denied"],
    [{ permissionProfile: "none" }, "permission_denied"],
    [{ platform: "other", platformDetail: "Smart TV" }, "agent_required"],
  ]
  for (const [overrides, code] of cases) {
    const result = evaluateDeviceCapabilityAuthorization({
      ownerEmail: OWNER_EMAIL,
      device: overrides === null ? null : device(overrides),
      capability: "brain:query",
    })
    assert.equal(result.allowed, false, `expected denial for ${code}`)
    if (!result.allowed) assert.equal(result.code, code)
  }

  // Monitor profile is denied every SHADOWCORE capability.
  for (const capability of DEVICE_SHADOWCORE_CAPABILITY_IDS) {
    const result = evaluateDeviceCapabilityAuthorization({
      ownerEmail: OWNER_EMAIL,
      device: device({ permissionProfile: "monitor" }),
      capability,
    })
    assert.equal(result.allowed, false)
  }
})

test("the authorization recheck rejects an expired or replaced session", () => {
  const session = { email: OWNER_EMAIL, reference: "a".repeat(24), expiresAt: Math.floor(NOW / 1000) + 60 }
  assert.equal(sessionStillAuthorized(session, { ownerEmail: OWNER_EMAIL, sessionReference: "a".repeat(24), now: NOW }), true)
  assert.equal(sessionStillAuthorized(session, { ownerEmail: OWNER_EMAIL, sessionReference: "a".repeat(24), now: NOW + 61_000 }), false)
  assert.equal(sessionStillAuthorized(session, { ownerEmail: OWNER_EMAIL, sessionReference: "b".repeat(24), now: NOW }), false)
  assert.equal(sessionStillAuthorized({ ...session, email: "other@example.test" }, { ownerEmail: OWNER_EMAIL, sessionReference: "a".repeat(24), now: NOW }), false)
  assert.equal(sessionStillAuthorized(null, { ownerEmail: OWNER_EMAIL, sessionReference: "a".repeat(24), now: NOW }), false)
})

test("the seven-step chain reports each stage independently and updates immutably", () => {
  const steps = createChainSteps()
  assert.equal(steps.length, 7)
  assert.deepEqual(steps.map((step) => step.id), [...DEVICE_CHAIN_ORDER])
  assert.ok(steps.every((step) => step.state === "pending"))
  const updated = updateChainStep(steps, "heart_verification", "failed", "HEART unavailable")
  assert.equal(updated.find((step) => step.id === "heart_verification")?.state, "failed")
  assert.equal(steps.find((step) => step.id === "heart_verification")?.state, "pending")
})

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

test("capability and owner-control routes reject anonymous and cross-origin callers", async () => {
  const context = { params: Promise.resolve({ id: DEVICE_ID }) }
  const anonymous = await capabilityPost(request(`/api/devices/${DEVICE_ID}/capabilities`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ capability: "learning:read" }),
  }), context)
  assert.equal(anonymous.status, 401)

  const crossOrigin = await capabilityPost(request(`/api/devices/${DEVICE_ID}/capabilities`, {
    method: "POST",
    headers: { origin: "https://attacker.example", "content-type": "application/json" },
    body: JSON.stringify({ capability: "learning:read" }),
  }), context)
  assert.equal(crossOrigin.status, 403)

  const anonymousControl = await ownerControlGet(request("/api/owner/control"))
  assert.equal(anonymousControl.status, 401)
  const crossOriginControl = await ownerControlGet(request("/api/owner/control", { headers: { origin: "https://attacker.example" } }))
  assert.equal(crossOriginControl.status, 403)
})

test("capability requests validate input before any registry or SHADOWCORE access", async () => {
  const token = await createAdminSession(OWNER_EMAIL)
  const context = { params: Promise.resolve({ id: DEVICE_ID }) }

  const unsupported = await capabilityPost(request(`/api/devices/${DEVICE_ID}/capabilities`, {
    method: "POST", cookie: token, headers: { "content-type": "application/json" },
    body: JSON.stringify({ capability: "devices:manage" }),
  }), context)
  assert.equal(unsupported.status, 400)

  const missingQuery = await capabilityPost(request(`/api/devices/${DEVICE_ID}/capabilities`, {
    method: "POST", cookie: token, headers: { "content-type": "application/json" },
    body: JSON.stringify({ capability: "brain:query", query: "   " }),
  }), context)
  assert.equal(missingQuery.status, 400)

  const badId = await capabilityPost(request("/api/devices/not-a-uuid/capabilities", {
    method: "POST", cookie: token, headers: { "content-type": "application/json" },
    body: JSON.stringify({ capability: "learning:read" }),
  }), { params: Promise.resolve({ id: "not-a-uuid" }) })
  assert.equal(badId.status, 404)
})

test("owner control and overview expose the recognised owner without fabricating device state", async () => {
  const token = await createAdminSession(OWNER_EMAIL)
  const control = await ownerControlGet(request("/api/owner/control", { cookie: token }))
  assert.equal(control.status, 200)
  assert.equal(control.headers.get("cache-control"), "no-store")
  const controlBody = await control.json() as {
    owner: { recognized: boolean; primaryAdministrator: boolean; ownerEmail: string; role: string }
    ecosystem: { entries: Array<{ targetId: string; state: string; deviceId: string | null }>; summary: { targets: number; registered: number } }
    principals: Array<{ kind: string; ownerAccess: boolean }>
    devices: unknown[]
    restrictedCommands: { probes: unknown[] }
    authorizationChain: { steps: unknown[] }
  }
  assert.equal(controlBody.owner.recognized, true)
  assert.equal(controlBody.owner.primaryAdministrator, true)
  assert.equal(controlBody.owner.role, "owner")
  assert.equal(controlBody.owner.ownerEmail, OWNER_EMAIL)
  assert.equal(controlBody.principals.length, 5)
  assert.equal(controlBody.principals.find((principal) => principal.kind === "owner")?.ownerAccess, true)
  assert.equal(controlBody.principals.find((principal) => principal.kind === "device")?.ownerAccess, false)
  assert.equal(controlBody.ecosystem.entries.length, 5)
  assert.equal(controlBody.ecosystem.summary.targets, 5)
  assert.equal(controlBody.ecosystem.summary.registered, 0)
  for (const entry of controlBody.ecosystem.entries) {
    assert.equal(entry.state, "not_registered")
    assert.equal(entry.deviceId, null)
  }
  assert.deepEqual(controlBody.devices, [])
  assert.equal(controlBody.restrictedCommands.probes.length, 4)
  assert.equal(controlBody.authorizationChain.steps.length, 7)

  const overview = await overviewGet(request("/api/overview", { cookie: token }))
  assert.equal(overview.status, 200)
  const overviewBody = await overview.json() as {
    owner: { recognized: boolean; primaryAdministrator: boolean; role: string }
    ecosystem: { summary: { targets: number; registered: number } }
  }
  assert.equal(overviewBody.owner.recognized, true)
  assert.equal(overviewBody.owner.primaryAdministrator, true)
  assert.equal(overviewBody.owner.role, "owner")
  assert.equal(overviewBody.ecosystem.summary.targets, 5)
  assert.equal(overviewBody.ecosystem.summary.registered, 0)
})
