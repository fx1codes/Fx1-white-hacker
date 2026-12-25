import test from "node:test"
import assert from "node:assert/strict"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { GET as listDevices, POST as createDevice } from "../app/api/devices/route.ts"
import { POST as enrollDevice } from "../app/api/devices/enroll/route.ts"
import { GET as listConversations } from "../app/api/conversations/route.ts"
import { GET as diagnostics } from "../app/api/shadowcore/diagnostics/route.ts"
import { GET as listProviders } from "../app/api/providers/route.ts"
import { GET as listAudit } from "../app/api/audit/route.ts"
import { POST as heartbeat } from "../app/api/devices/heartbeat/route.ts"
import { POST as deviceLogout } from "../app/api/devices/session/logout/route.ts"
import { POST as deviceActionResponse } from "../app/api/devices/actions/route.ts"
import { POST as deviceVoice } from "../app/api/devices/voice/route.ts"
import { GET as deviceDiagnostics } from "../app/api/devices/[id]/diagnostics/route.ts"
import { GET as ownerDeviceActions, POST as createOwnerAction } from "../app/api/devices/[id]/actions/route.ts"

const ORIGIN = "https://white-hacker.example.test"

function request(path: string, init: { method?: string; headers?: Record<string, string>; body?: string } = {}) {
  return new NextRequest(`${ORIGIN}${path}`, {
    method: init.method ?? "GET",
    headers: { origin: ORIGIN, ...(init.headers ?? {}) },
    body: init.body,
  })
}

test("owner-scoped workstation routes reject anonymous requests", async () => {
  const checks = await Promise.all([
    listDevices(request("/api/devices")),
    createDevice(request("/api/devices", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({}) })),
    listConversations(request("/api/conversations")),
    diagnostics(request("/api/shadowcore/diagnostics")),
    listProviders(request("/api/providers")),
    listAudit(request("/api/audit")),
  ])
  for (const response of checks) {
    assert.equal(response.status, 401)
    assert.equal(response.headers.get("cache-control"), "no-store")
  }
})

test("owner-scoped workstation routes reject cross-origin requests before authentication", async () => {
  const crossOrigin = await listDevices(request("/api/devices", { headers: { origin: "https://attacker.example" } }))
  assert.equal(crossOrigin.status, 403)

  const diagnosticsCrossOrigin = await diagnostics(request("/api/shadowcore/diagnostics", { headers: { origin: "https://attacker.example" } }))
  assert.equal(diagnosticsCrossOrigin.status, 403)
})

test("device enrollment endpoint requires JSON and rejects malformed payloads without touching the registry", async () => {
  const wrongType = await enrollDevice(request("/api/devices/enroll", { method: "POST", headers: { "content-type": "text/plain" }, body: "{}" }))
  assert.equal(wrongType.status, 415)

  const malformed = await enrollDevice(request("/api/devices/enroll", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ deviceKey: "not-a-uuid", pairingCode: "ABCD-2345" }) }))
  assert.equal(malformed.status, 400)

  const deviceKey = "22222222-2222-4222-8222-222222222222"
  const invalidInspection = await enrollDevice(request("/api/devices/enroll", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      deviceKey,
      pairingCode: "ABCD-2345",
      inspection: { platform: "android", apis: { rootShell: true } },
    }),
  }))
  assert.equal(invalidInspection.status, 400)

  const invalidKeyStorage = await enrollDevice(request("/api/devices/enroll", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ deviceKey, pairingCode: "ABCD-2345", keyStorage: "platform_authenticator" }),
  }))
  assert.equal(invalidKeyStorage.status, 400)

  const invalidPublicKey = await enrollDevice(request("/api/devices/enroll", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ deviceKey, pairingCode: "ABCD-2345", publicKey: "not-a-key" }),
  }))
  assert.equal(invalidPublicKey.status, 400)
})

test("device-authenticated companion routes require JSON and a device credential before touching the registry", async () => {
  const jsonOnly = await heartbeat(request("/api/devices/heartbeat", { method: "POST", headers: { "content-type": "text/plain" }, body: "{}" }))
  assert.equal(jsonOnly.status, 415)

  const malformed = await heartbeat(request("/api/devices/heartbeat", { method: "POST", headers: { "content-type": "application/json" }, body: "[" }))
  assert.equal(malformed.status, 400)

  const noCredential = await heartbeat(request("/api/devices/heartbeat", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ appVersion: "1.0.0" }),
  }))
  assert.equal(noCredential.status, 401)

  const wrongActionType = await deviceActionResponse(request("/api/devices/actions", { method: "POST", headers: { "content-type": "text/plain" }, body: "{}" }))
  assert.equal(wrongActionType.status, 415)
  const noActionCredential = await deviceActionResponse(request("/api/devices/actions", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ actionId: "00000000-0000-4000-8000-000000000000", decision: "accept" }),
  }))
  assert.equal(noActionCredential.status, 401)

  const voiceNoCredential = await deviceVoice(request("/api/devices/voice", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ transcript: "hello" }),
  }))
  assert.equal(voiceNoCredential.status, 401)

  const logoutNoCredential = await deviceLogout(request("/api/devices/session/logout", { method: "POST" }))
  assert.equal(logoutNoCredential.status, 401)
})

test("owner device diagnostics and approved-action routes reject anonymous and cross-origin requests", async () => {
  const deviceId = "11111111-1111-4111-8111-111111111111"
  const context = { params: Promise.resolve({ id: deviceId }) }

  const anonymousDiagnostics = await deviceDiagnostics(request(`/api/devices/${deviceId}/diagnostics`), context)
  assert.equal(anonymousDiagnostics.status, 401)
  const anonymousActions = await ownerDeviceActions(request(`/api/devices/${deviceId}/actions`), context)
  assert.equal(anonymousActions.status, 401)
  const anonymousCreate = await createOwnerAction(request(`/api/devices/${deviceId}/actions`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ type: "ping", confirmed: true }),
  }), context)
  assert.equal(anonymousCreate.status, 401)

  const crossOrigin = await deviceDiagnostics(request(`/api/devices/${deviceId}/diagnostics`, { headers: { origin: "https://attacker.example" } }), context)
  assert.equal(crossOrigin.status, 403)
  const crossOriginCreate = await createOwnerAction(request(`/api/devices/${deviceId}/actions`, {
    method: "POST",
    headers: { origin: "https://attacker.example", "content-type": "application/json" },
    body: JSON.stringify({ type: "ping", confirmed: true }),
  }), context)
  assert.equal(crossOriginCreate.status, 403)
})
