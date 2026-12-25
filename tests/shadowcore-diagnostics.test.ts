import test from "node:test"
import assert from "node:assert/strict"
import { generateKeyPairSync } from "node:crypto"
import { describeShadowcoreConfiguration, diagnoseShadowcore } from "../lib/shadowcore-client.ts"

const { privateKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()
const KEY_ID = "white-hacker-diagnostics"

function configuredEnv() {
  return {
    NODE_ENV: "production",
    SHADOWCORE_ORIGIN: "https://shadowcore.example.test",
    SHADOWCORE_SERVICE_KEY_ID: KEY_ID,
    SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
  }
}

test("configuration summary reports presence without exposing secrets", () => {
  const summary = describeShadowcoreConfiguration(configuredEnv())
  assert.deepEqual(summary, {
    origin: true,
    keyId: true,
    privateKey: true,
    originHost: "shadowcore.example.test",
    localInsecureDevAllowed: false,
  })
  assert.equal(JSON.stringify(summary).includes(privateKeyPem), false)
  const missing = describeShadowcoreConfiguration({})
  assert.equal(missing.origin, false)
  assert.equal(missing.originHost, null)
})

test("diagnostics report not_configured and configuration_error distinctly", async () => {
  const missing = await diagnoseShadowcore({ env: {} })
  assert.equal(missing.overall, "not_configured")
  assert.equal(missing.verify.state, "not_configured")

  const broken = await diagnoseShadowcore({ env: { ...configuredEnv(), SHADOWCORE_ORIGIN: "http://shadowcore.example.test" } })
  assert.equal(broken.overall, "configuration_error")
  assert.equal(broken.verify.state, "configuration_error")
})

test("diagnostics verify the signed channel and learning storage", async () => {
  const now = Date.parse("2026-12-24T10:00:00.000Z")
  const calls: string[] = []
  const fetcher: typeof fetch = async (input) => {
    const url = new URL(String(input))
    calls.push(url.pathname)
    if (url.pathname.endsWith("/auth/verify")) {
      return Response.json({ authenticated: true, serviceId: "white-hacker", keyId: KEY_ID, permissions: ["service:verify", "service:status:read"] })
    }
    if (url.pathname.endsWith("/learning/status")) {
      return Response.json({ serviceId: "white-hacker", learningStorage: "ready", checkedAt: new Date(now).toISOString() })
    }
    if (url.pathname.endsWith("/status")) {
      return Response.json({ serviceId: "white-hacker", status: "available", checkedAt: new Date(now - 2_000).toISOString() })
    }
    if (url.pathname.endsWith("/capabilities")) {
      return Response.json({
        apiVersion: "v1",
        engine: "SHADOWCORE",
        capabilities: {
          conversation: { endpoint: "/api/integrations/white-hacker/v1/brain/query", streaming: false },
          reasoning: ["provider-routing", "deterministic-fallback", "structured-response"],
          providers: ["gemini", "deterministic"],
          memory: ["account-scoped-approved-knowledge"],
          cancellation: "client-disconnect",
          execution: "recommendations-only; no remote tool execution",
        },
        unavailable: ["vision-api", "audio-api"],
      })
    }
    return new Response(null, { status: 404 })
  }
  const result = await diagnoseShadowcore({ env: configuredEnv(), fetcher, now: () => now })
  assert.equal(result.overall, "verified")
  assert.equal(result.verify.state, "verified")
  assert.deepEqual(result.verify.permissions, ["service:verify", "service:status:read"])
  assert.equal(result.verify.keyIdMatches, true)
  assert.equal(result.status.state, "verified")
  assert.equal(result.learning.state, "verified")
  assert.equal(result.learning.storage, "ready")
  assert.deepEqual(calls.map((path) => path.split("/").at(-1)), ["verify", "status", "status", "capabilities"])
  assert.equal(result.capabilities.state, "verified")
  assert.equal(result.capabilities.engine, "SHADOWCORE")
  assert.equal(result.capabilities.apiVersion, "v1")
  assert.equal(result.capabilities.conversation?.streaming, false)
  assert.deepEqual(result.capabilities.providers, ["gemini", "deterministic"])
  assert.deepEqual(result.capabilities.unavailable, ["vision-api", "audio-api"])
  assert.equal(result.publicKeyFingerprint?.startsWith("sha256:"), true)
  assert.equal(JSON.stringify(result).includes(privateKeyPem), false)
  assert.equal(result.configurationChecks.find((check) => check.field === "privateKey")?.valid, true)
  assert.equal(result.configurationChecks.find((check) => check.field === "deviceId")?.present, false)
  assert.deepEqual(result.permissionCoverage.granted, ["service:verify", "service:status:read"])
  assert.equal(result.permissionCoverage.missing?.includes("brain:query"), true)
})

test("diagnostics never report verified when the service rejects or omits status", async () => {
  const denied = await diagnoseShadowcore({
    env: configuredEnv(),
    fetcher: async () => new Response(null, { status: 401 }),
  })
  assert.equal(denied.overall, "authentication_failed")
  assert.equal(denied.verify.state, "authentication_failed")

  let call = 0
  const missingStatus = await diagnoseShadowcore({
    env: configuredEnv(),
    fetcher: async () => {
      call += 1
      if (call === 1) return Response.json({ authenticated: true, serviceId: "white-hacker", keyId: KEY_ID, permissions: ["service:verify", "service:status:read"] })
      return Response.json({ serviceId: "white-hacker", status: "available", checkedAt: "not-a-timestamp" })
    },
  })
  assert.equal(missingStatus.overall, "service_unavailable")
  assert.equal(missingStatus.status.state, "rejected")
})
