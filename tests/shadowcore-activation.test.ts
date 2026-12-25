import test from "node:test"
import assert from "node:assert/strict"
import { generateKeyPairSync } from "node:crypto"
import { evaluateShadowcoreConfig, validateShadowcoreConfigField } from "../lib/shadowcore-config.ts"
import { diagnoseShadowcore, type ShadowcoreDiagnostics } from "../lib/shadowcore-client.ts"
import { buildShadowcoreActivationChecklist } from "../lib/shadowcore-activation.ts"
import type { RevocationSummary } from "../lib/shadowcore-revocations.ts"

const GENERATED_KEY_ID = "white-hacker-5682645665f0"
const DEVICE_ID = "8f8f2d3a-4b6a-4f2b-9a6d-2a7e6f0c1b2d"
const DEVICE_TOKEN = "C".repeat(43)
const ACCOUNT_ID = `fx1_${"e".repeat(64)}`
const NOW = Date.parse("2026-12-25T10:00:00.000Z")
const { privateKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()

const EXPECTED_LABELS = [
  "Private key configured",
  "Service key ID configured",
  "Public key registered in SHADOWCORE",
  "Service identity authenticated",
  "HEART verified",
  "BRAIN authorized",
  "MIND available",
  "Device enrolled",
  "Revocations synchronized",
]

function validEnv() {
  return {
    NODE_ENV: "production",
    SHADOWCORE_ORIGIN: "https://shadowcore.example.test",
    SHADOWCORE_SERVICE_KEY_ID: GENERATED_KEY_ID,
    SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
    FX1_DEVICE_ID: DEVICE_ID,
    FX1_DEVICE_TOKEN: DEVICE_TOKEN,
    FX1_ACCOUNT_ID: ACCOUNT_ID,
  }
}

function verifiedFetcher(granted: string[] = ["service:verify", "service:status:read", "brain:query"]): typeof fetch {
  return async (input) => {
    const url = new URL(String(input))
    if (url.pathname.endsWith("/auth/verify")) {
      return Response.json({ authenticated: true, serviceId: "white-hacker", keyId: GENERATED_KEY_ID, permissions: granted })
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
}

const synced: RevocationSummary = { total: 0, pending: 0, delivered: 0, failed: 0, lastError: null }

test("the generated SHADOWCORE service key ID and Ed25519 PKCS#8 PEM are accepted", () => {
  assert.deepEqual(validateShadowcoreConfigField("keyId", GENERATED_KEY_ID, validEnv()), { ok: true })
  assert.deepEqual(validateShadowcoreConfigField("privateKey", privateKeyPem, validEnv()), { ok: true })

  const evaluation = evaluateShadowcoreConfig(validEnv(), {})
  assert.equal(evaluation.serviceChannel.configured, true)
  assert.equal(evaluation.checks.find((check) => check.field === "keyId")?.valid, true)
  assert.equal(evaluation.publicKeyPem?.startsWith("-----BEGIN PUBLIC KEY-----"), true)
  assert.equal(evaluation.publicKeyFingerprint?.startsWith("sha256:"), true)
})

test("an unconfigured deployment leaves SHADOWCORE-facing checklist steps unverified", () => {
  const evaluation = evaluateShadowcoreConfig({}, {})
  const checklist = buildShadowcoreActivationChecklist({
    checks: evaluation.checks,
    publicKeyFingerprint: evaluation.publicKeyFingerprint,
    deviceCredential: evaluation.deviceCredential,
    diagnostics: null,
    revocations: null,
  })
  assert.deepEqual(checklist.items.map((item) => item.label), EXPECTED_LABELS)
  assert.equal(checklist.total, 9)
  assert.equal(checklist.complete, 0)
  assert.equal(checklist.readyForActivation, false)
  assert.equal(checklist.items.find((item) => item.id === "private_key_configured")?.state, "pending")
  assert.equal(checklist.items.find((item) => item.id === "service_key_id_configured")?.state, "pending")
  assert.equal(checklist.items.find((item) => item.id === "public_key_registered")?.state, "unverified")
  assert.equal(checklist.items.find((item) => item.id === "service_identity_authenticated")?.state, "unverified")
  assert.equal(checklist.items.find((item) => item.id === "heart_verified")?.state, "unverified")
  assert.equal(checklist.items.find((item) => item.id === "brain_authorized")?.state, "unverified")
  assert.equal(checklist.items.find((item) => item.id === "mind_available")?.state, "unverified")
  assert.equal(checklist.items.find((item) => item.id === "device_enrolled")?.state, "pending")
  assert.equal(checklist.items.find((item) => item.id === "revocations_synchronized")?.state, "unverified")
})

test("only a verified signed probe completes every SHADOWCORE-facing step", async () => {
  const env = validEnv()
  const evaluation = evaluateShadowcoreConfig(env, {})
  const diagnostics = await diagnoseShadowcore({ env, fetcher: verifiedFetcher(), now: () => NOW })
  const checklist = buildShadowcoreActivationChecklist({
    checks: diagnostics.configurationChecks,
    publicKeyFingerprint: diagnostics.publicKeyFingerprint,
    deviceCredential: {
      configured: diagnostics.deviceCredential.configured,
      valid: diagnostics.deviceCredential.valid,
      anyPresent: diagnostics.deviceCredential.deviceIdPresent || diagnostics.deviceCredential.tokenPresent,
    },
    diagnostics,
    revocations: synced,
  })
  assert.equal(diagnostics.overall, "verified")
  assert.equal(evaluation.serviceChannel.configured, true)
  assert.deepEqual(checklist.items.map((item) => item.label), EXPECTED_LABELS)
  assert.equal(checklist.complete, 9)
  assert.equal(checklist.readyForActivation, true)
  assert.equal(checklist.items.every((item) => item.state === "complete"), true)
  assert.equal(checklist.items.find((item) => item.id === "private_key_configured")?.verifiedBy, "configuration")
  assert.equal(checklist.items.find((item) => item.id === "public_key_registered")?.verifiedBy, "signed_probe")

  const serialized = JSON.stringify(checklist)
  assert.equal(serialized.includes(privateKeyPem), false)
  assert.equal(serialized.includes(privateKeyPem.split("\n")[1]), false)
  assert.equal(serialized.includes(DEVICE_TOKEN), false)
})

test("a rejected signed identity blocks registration and authentication without claiming connection", async () => {
  const env = validEnv()
  const diagnostics: ShadowcoreDiagnostics = await diagnoseShadowcore({
    env,
    fetcher: async () => new Response(null, { status: 401 }),
    now: () => NOW,
  })
  const checklist = buildShadowcoreActivationChecklist({
    checks: diagnostics.configurationChecks,
    publicKeyFingerprint: diagnostics.publicKeyFingerprint,
    deviceCredential: {
      configured: diagnostics.deviceCredential.configured,
      valid: diagnostics.deviceCredential.valid,
      anyPresent: true,
    },
    diagnostics,
    revocations: synced,
  })
  assert.equal(checklist.readyForActivation, false)
  for (const id of ["public_key_registered", "service_identity_authenticated", "heart_verified"]) {
    assert.equal(checklist.items.find((item) => item.id === id)?.state, "blocked", id)
  }
  assert.equal(checklist.items.find((item) => item.id === "brain_authorized")?.state, "blocked")
  assert.equal(checklist.items.find((item) => item.id === "mind_available")?.state, "blocked")
  // Configuration-only steps still reflect the valid local configuration.
  assert.equal(checklist.items.find((item) => item.id === "private_key_configured")?.state, "complete")
  assert.equal(checklist.items.find((item) => item.id === "service_key_id_configured")?.state, "complete")
})

test("missing brain:query grant keeps BRAIN blocked, and pending revocations stay pending", async () => {
  const env = validEnv()
  const diagnostics = await diagnoseShadowcore({
    env,
    fetcher: verifiedFetcher(["service:verify", "service:status:read"]),
    now: () => NOW,
  })
  const checklist = buildShadowcoreActivationChecklist({
    checks: diagnostics.configurationChecks,
    publicKeyFingerprint: diagnostics.publicKeyFingerprint,
    deviceCredential: {
      configured: diagnostics.deviceCredential.configured,
      valid: diagnostics.deviceCredential.valid,
      anyPresent: true,
    },
    diagnostics,
    revocations: { total: 2, pending: 2, delivered: 0, failed: 0, lastError: "endpoint_not_found" },
  })
  assert.equal(checklist.items.find((item) => item.id === "brain_authorized")?.state, "blocked")
  assert.match(checklist.items.find((item) => item.id === "brain_authorized")?.detail ?? "", /brain:query/)
  assert.equal(checklist.items.find((item) => item.id === "revocations_synchronized")?.state, "pending")
  assert.equal(checklist.readyForActivation, false)
})

test("missing device credential keeps BRAIN pending and device enrollment pending", async () => {
  const env = { ...validEnv(), FX1_DEVICE_ID: "", FX1_DEVICE_TOKEN: "" }
  const evaluation = evaluateShadowcoreConfig(env, {})
  const diagnostics = await diagnoseShadowcore({ env, fetcher: verifiedFetcher(), now: () => NOW })
  const checklist = buildShadowcoreActivationChecklist({
    checks: diagnostics.configurationChecks,
    publicKeyFingerprint: diagnostics.publicKeyFingerprint,
    deviceCredential: evaluation.deviceCredential,
    diagnostics,
    revocations: synced,
  })
  assert.equal(checklist.items.find((item) => item.id === "brain_authorized")?.state, "pending")
  assert.equal(checklist.items.find((item) => item.id === "device_enrolled")?.state, "pending")
  assert.equal(checklist.readyForActivation, false)
})
