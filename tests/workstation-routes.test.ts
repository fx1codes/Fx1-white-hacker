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
})
