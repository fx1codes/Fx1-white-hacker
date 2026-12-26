import test from "node:test"
import assert from "node:assert/strict"
import { generateKeyPairSync } from "node:crypto"
import {
  DEFAULT_ENGINE_URL,
  SHADOWCORE_CONFIG_FIELDS,
  decryptPortalShadowcoreValues,
  encryptPortalShadowcoreValues,
  evaluateShadowcoreConfig,
  isTrustedEngineOrigin,
  parseEngineTrustedOrigins,
  pickPortalShadowcoreValues,
  validateShadowcoreConfigField,
} from "../lib/shadowcore-config.ts"

const { privateKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()
const { privateKey: rsaPrivateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 })
const rsaPem = rsaPrivateKey.export({ type: "pkcs8", format: "pem" }).toString()
const DEVICE_ID = "8f8f2d3a-4b6a-4f2b-9a6d-2a7e6f0c1b2d"
const DEVICE_TOKEN = "A".repeat(43)
const ACCOUNT_ID = `fx1_${"b".repeat(64)}`
const KEY_ID = "white-hacker-2026-01"
const SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"

function validEnv() {
  return {
    NODE_ENV: "production",
    SHADOWCORE_ORIGIN: "https://shadowcore.example.test",
    SHADOWCORE_SERVICE_KEY_ID: KEY_ID,
    SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
    FX1_DEVICE_ID: DEVICE_ID,
    FX1_DEVICE_TOKEN: DEVICE_TOKEN,
    FX1_ACCOUNT_ID: ACCOUNT_ID,
  }
}

test("an empty environment reports every required field missing and no connection", () => {
  const evaluation = evaluateShadowcoreConfig({}, {})
  assert.equal(evaluation.serviceChannel.configured, false)
  assert.equal(evaluation.serviceChannel.anyPresent, false)
  assert.equal(evaluation.deviceCredential.configured, false)
  assert.deepEqual(evaluation.missing, ["origin", "keyId", "privateKey", "deviceId", "deviceToken"])
  assert.deepEqual(evaluation.invalid, [])
  assert.equal(evaluation.publicKeyPem, null)
  assert.equal(evaluation.checks.every((check) => !check.secret || check.issue === null || check.issue === "Missing."), true)
})

test("a complete environment validates the service channel, device credential and derived public key", () => {
  const env = validEnv()
  const evaluation = evaluateShadowcoreConfig(env, {})
  assert.equal(evaluation.serviceChannel.configured, true)
  assert.equal(evaluation.deviceCredential.configured, true)
  assert.equal(evaluation.missing.length, 0)
  assert.equal(evaluation.invalid.length, 0)
  assert.equal(evaluation.publicKeyPem?.startsWith("-----BEGIN PUBLIC KEY-----"), true)
  assert.equal(evaluation.publicKeyFingerprint?.startsWith("sha256:"), true)
  assert.equal(evaluation.resolved.origin?.origin, "https://shadowcore.example.test")
  assert.equal(evaluation.resolved.engineUrl, DEFAULT_ENGINE_URL)

  // Reports never carry secret values.
  const serializedChecks = JSON.stringify(evaluation.checks)
  assert.equal(serializedChecks.includes(privateKeyPem), false)
  assert.equal(serializedChecks.includes(DEVICE_TOKEN), false)
  assert.equal(JSON.stringify(evaluation.publicKeyPem).includes("PRIVATE KEY"), false)
})

test("invalid values are reported per field with sanitized issues", () => {
  const env = validEnv()
  const cases: Array<{ field: Parameters<typeof validateShadowcoreConfigField>[0]; value: string; pattern: RegExp }> = [
    { field: "origin", value: "http://shadowcore.example.test", pattern: /Plain HTTP/ },
    { field: "origin", value: "https://shadowcore.example.test/path", pattern: /origin only/i },
    { field: "origin", value: "https://user:pass@shadowcore.example.test", pattern: /credentials/ },
    { field: "keyId", value: "bad key id", pattern: /key ID pattern/ },
    { field: "privateKey", value: "not a key", pattern: /PKCS#8 PEM/ },
    { field: "privateKey", value: rsaPem, pattern: /Ed25519/ },
    { field: "deviceId", value: "device-test", pattern: /UUID/ },
    { field: "deviceToken", value: "short", pattern: /43-128/ },
    { field: "accountId", value: "fx1_nothex", pattern: /64 lowercase hex/ },
    { field: "engineUrl", value: "http://engine.example.test:8765", pattern: /HTTPS origin or a loopback/ },
    { field: "localEngineToken", value: "replace-with-a-random-local-token", pattern: /placeholder/ },
  ]
  for (const entry of cases) {
    const result = validateShadowcoreConfigField(entry.field, entry.value, env)
    assert.equal(result.ok, false, `${entry.field} should reject ${entry.value.slice(0, 24)}`)
    if (!result.ok) assert.match(result.issue, entry.pattern)
  }
})

test("HTTPS engine origins are accepted only when explicitly allowlisted; loopback stays local", () => {
  const env = validEnv()

  const rejected = evaluateShadowcoreConfig({ ...env, FX1_ENGINE_URL: "https://engine.example.test" }, {})
  assert.equal(rejected.invalid.includes("engineUrl"), true)
  assert.equal(rejected.resolved.engineUrl, DEFAULT_ENGINE_URL)
  const rejectedCheck = rejected.checks.find((check) => check.field === "engineUrl")
  assert.match(rejectedCheck?.issue ?? "", /FX1_ENGINE_TRUSTED_ORIGINS/)

  const allowed = evaluateShadowcoreConfig(
    {
      ...env,
      FX1_ENGINE_URL: "https://engine.example.test",
      FX1_ENGINE_TRUSTED_ORIGINS: "https://other.example.test https://engine.example.test",
    },
    {},
  )
  assert.equal(allowed.invalid.length, 0)
  assert.equal(allowed.resolved.engineUrl, "https://engine.example.test")

  const loopback = evaluateShadowcoreConfig({ ...env, FX1_ENGINE_URL: "http://127.0.0.1:8765" }, {})
  assert.equal(loopback.invalid.length, 0)
  assert.equal(loopback.resolved.engineUrl, "http://127.0.0.1:8765")

  const portalRejected = evaluateShadowcoreConfig(env, { engineUrl: "https://engine.example.test" })
  assert.equal(portalRejected.invalid.includes("engineUrl"), true)

  const portalAllowed = evaluateShadowcoreConfig(
    { ...env, FX1_ENGINE_TRUSTED_ORIGINS: "https://engine.example.test" },
    { engineUrl: "https://engine.example.test" },
  )
  assert.equal(portalAllowed.invalid.length, 0)
  assert.equal(portalAllowed.resolved.engineUrl, "https://engine.example.test")
})

test("the engine allowlist accepts only bare HTTPS or loopback origins", () => {
  const origins = parseEngineTrustedOrigins({
    NODE_ENV: "production",
    FX1_ENGINE_TRUSTED_ORIGINS: [
      "https://engine.example.test",
      "https://engine.example.test/path",
      "https://user:pass@engine.example.test",
      "https://engine.example.test?query=1",
      "https://engine.example.test#fragment",
      "http://engine.example.test",
      "http://127.0.0.1:8765",
      "http://localhost:9000",
      "*",
      "not-a-url",
    ].join(","),
  })
  assert.deepEqual([...origins].sort(), [
    "http://127.0.0.1:8765",
    "http://localhost:9000",
    "https://engine.example.test",
  ])

  const env = { NODE_ENV: "production", FX1_ENGINE_TRUSTED_ORIGINS: "https://engine.example.test" }
  assert.equal(isTrustedEngineOrigin("https://engine.example.test", env), true)
  assert.equal(isTrustedEngineOrigin("https://engine.example.test/", env), true)
  assert.equal(isTrustedEngineOrigin("https://other.example.test", env), false)
  assert.equal(isTrustedEngineOrigin("https://user:pass@engine.example.test", env), false)
  assert.equal(isTrustedEngineOrigin("http://127.0.0.1:8765", env), true)
  assert.equal(isTrustedEngineOrigin("http://localhost:8765", env), true)
  assert.equal(isTrustedEngineOrigin("http://engine.example.test", env), false)
  assert.equal(isTrustedEngineOrigin("not-a-url", env), false)
})

test("loopback HTTP requires both NODE_ENV=development and the explicit opt-in", () => {
  const base = validEnv()
  const withoutFlag = evaluateShadowcoreConfig(
    { ...base, NODE_ENV: "development", SHADOWCORE_ORIGIN: "http://127.0.0.1:3000" },
    {},
  )
  assert.equal(withoutFlag.invalid.includes("origin"), true)
  assert.equal(withoutFlag.serviceChannel.configured, false)

  const withFlag = evaluateShadowcoreConfig(
    { ...base, NODE_ENV: "development", SHADOWCORE_ORIGIN: "http://127.0.0.1:3000", SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV: "true" },
    {},
  )
  assert.equal(withFlag.invalid.length, 0)
  assert.equal(withFlag.serviceChannel.configured, true)

  const productionFlag = evaluateShadowcoreConfig(
    { ...base, NODE_ENV: "production", SHADOWCORE_ORIGIN: "http://127.0.0.1:3000", SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV: "true" },
    {},
  )
  assert.equal(productionFlag.invalid.includes("origin"), true)
})

test("environment values are authoritative and portal values fill only missing fields", () => {
  const env = { NODE_ENV: "production", SHADOWCORE_SERVICE_KEY_ID: KEY_ID }
  const portal = {
    origin: "https://portal.shadowcore.example.test",
    privateKey: privateKeyPem,
    deviceId: DEVICE_ID,
    deviceToken: DEVICE_TOKEN,
    accountId: ACCOUNT_ID,
  }
  const evaluation = evaluateShadowcoreConfig(env, portal)
  assert.equal(evaluation.serviceChannel.configured, true)
  assert.equal(evaluation.resolved.origin?.origin, "https://portal.shadowcore.example.test")
  assert.equal(evaluation.checks.find((check) => check.field === "keyId")?.source, "environment")
  assert.equal(evaluation.checks.find((check) => check.field === "origin")?.source, "portal")

  const overridden = evaluateShadowcoreConfig(
    { ...env, SHADOWCORE_ORIGIN: "https://environment.shadowcore.example.test" },
    portal,
  )
  assert.equal(overridden.resolved.origin?.origin, "https://environment.shadowcore.example.test")
  assert.equal(overridden.checks.find((check) => check.field === "origin")?.source, "environment")
})

test("portal values are allowlisted, bounded and normalized", () => {
  const picked = pickPortalShadowcoreValues({
    origin: "  https://shadowcore.example.test  ",
    privateKey: "x".repeat(9_000),
    unknown: "ignored",
    deviceId: 42,
    allowInsecureLocalDev: true,
    requestedPermissions: ["brain:query", "not:a:permission", "brain:query"],
  })
  assert.equal(picked.origin, "https://shadowcore.example.test")
  assert.equal(picked.privateKey, undefined)
  assert.equal(picked.deviceId, undefined)
  assert.equal(picked.allowInsecureLocalDev, true)
  assert.deepEqual(picked.requestedPermissions, ["brain:query"])
  assert.equal((picked as Record<string, unknown>).unknown, undefined)
})

test("portal credentials encrypt with AES-256-GCM and reject wrong keys or tampering", () => {
  const values = {
    origin: "https://shadowcore.example.test",
    keyId: KEY_ID,
    privateKey: privateKeyPem,
    deviceId: DEVICE_ID,
    deviceToken: DEVICE_TOKEN,
    requestedPermissions: ["brain:query", "learning:read"],
  }
  const encrypted = encryptPortalShadowcoreValues(values, SESSION_SECRET)
  assert.ok(encrypted)
  assert.equal(encrypted.ciphertext.includes("PRIVATE KEY"), false)
  assert.deepEqual(decryptPortalShadowcoreValues(encrypted, SESSION_SECRET), pickPortalShadowcoreValues(values))

  assert.equal(decryptPortalShadowcoreValues(encrypted, "another-session-secret-that-is-also-32-chars"), null)
  assert.equal(encryptPortalShadowcoreValues(values, "too-short"), null)

  const tamperedCiphertext = { ...encrypted, ciphertext: Buffer.from("tampered").toString("base64") }
  assert.equal(decryptPortalShadowcoreValues(tamperedCiphertext, SESSION_SECRET), null)
  const tamperedTag = { ...encrypted, tag: Buffer.alloc(16).toString("base64") }
  assert.equal(decryptPortalShadowcoreValues(tamperedTag, SESSION_SECRET), null)
  const tamperedIv = { ...encrypted, iv: Buffer.alloc(12).toString("base64") }
  assert.equal(decryptPortalShadowcoreValues(tamperedIv, SESSION_SECRET), null)
})

test("every configuration field has a distinct environment variable and guidance", () => {
  const envNames = SHADOWCORE_CONFIG_FIELDS.map((spec) => spec.envName)
  assert.equal(new Set(envNames).size, envNames.length)
  assert.equal(envNames.includes("SHADOWCORE_ORIGIN"), true)
  assert.equal(envNames.includes("FX1_DEVICE_TOKEN"), true)
  assert.equal(envNames.includes("FX1_LOCAL_API_TOKEN"), true)
  assert.equal(SHADOWCORE_CONFIG_FIELDS.every((spec) => spec.formatHint.length > 10 && spec.usedFor.length > 10), true)
})
