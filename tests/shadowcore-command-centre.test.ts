import test from "node:test"
import assert from "node:assert/strict"
import { generateKeyPairSync, verify } from "node:crypto"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import {
  OWNER_ASSERTION_HEADER,
  verifyOwnerSessionAssertion,
} from "../lib/owner-session-assertion.ts"
import {
  canonicalizeShadowcoreRequest,
  verifyShadowcoreHeartAuthorization,
} from "../lib/shadowcore-client.ts"
import {
  COMMAND_CENTRE_COMMANDS,
  COMMAND_CENTRE_CONTRACT,
  COMMAND_CENTRE_FAILURE_STATUS,
  COMMAND_CENTRE_OUTCOMES,
  COMMAND_CENTRE_PHYSICAL_CONNECTIVITY,
  SHADOWCORE_COMMAND_CENTRE_PR,
  SHADOWCORE_COMMAND_CENTRE_VERSION,
  evaluateCommandCentreReadiness,
  evaluateCommandCentreTarget,
  fetchCommandCentreStatus,
  isCommandCentreCommand,
  sendCommandCentreCommand,
  type CommandCentreEnvironment,
} from "../lib/shadowcore-command-centre.ts"
import { OWNER_REAUTH_HEADER, isFreshAuthPurpose } from "../lib/owner-fresh-auth-shared.ts"
import { recognizeOwner } from "../lib/owner-identity.ts"
import { issueOwnerFreshAuthGrant } from "../lib/owner-fresh-auth.ts"
import {
  ADMIN_COOKIE,
  createAdminSession,
  getAdminSessionDetails,
  hashAdminPassword,
} from "../lib/admin-session.ts"
import { GET as commandCentreGet, POST as commandCentrePost } from "../app/api/shadowcore/command-centre/route.ts"

const ORIGIN = "https://fx1.example"
const OWNER_EMAIL = "owner@white-hacker.example.test"
const OWNER_PASSWORD = "owner-test-password-12345"
const LOCAL_DEVICE_ID = "44444444-4444-4444-8444-444444444444"
const FX1_DEVICE_ID = "55555555-5555-4555-8555-555555555555"
const ACCOUNT_ID = `fx1_${"c".repeat(64)}`
const SESSION_REF = "b".repeat(24)
const KEY_ID = "white-hacker-contract"
const DEVICE_TOKEN = "D".repeat(43)
const ORIGIN_URL = "https://shadowcore.example.test"
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

const { privateKey, publicKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()

const BASE_ENV: CommandCentreEnvironment = {
  NODE_ENV: "production",
  SHADOWCORE_ORIGIN: ORIGIN_URL,
  SHADOWCORE_SERVICE_KEY_ID: KEY_ID,
  SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
  FX1_DEVICE_ID,
  FX1_DEVICE_TOKEN: DEVICE_TOKEN,
  FX1_ACCOUNT_ID: ACCOUNT_ID,
  SHADOWCORE_COMMAND_CENTRE_ENABLED: "true",
}

const OWNER_SESSION = { sessionReference: SESSION_REF, accountId: ACCOUNT_ID, deviceId: FX1_DEVICE_ID }
const DISABLED_ENV: CommandCentreEnvironment = { ...BASE_ENV, SHADOWCORE_COMMAND_CENTRE_ENABLED: undefined }

process.env.FX1_ADMIN_EMAIL = OWNER_EMAIL
process.env.FX1_ADMIN_PASSWORD_HASH = hashAdminPassword(OWNER_PASSWORD)
delete process.env.FX1_ADMIN_PASSWORD
process.env.FX1_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
process.env.FX1_APP_ORIGIN = ORIGIN
process.env.SHADOWCORE_ORIGIN = ORIGIN_URL
process.env.SHADOWCORE_SERVICE_KEY_ID = KEY_ID
process.env.SHADOWCORE_SERVICE_PRIVATE_KEY = privateKeyPem
process.env.FX1_DEVICE_ID = FX1_DEVICE_ID
process.env.FX1_DEVICE_TOKEN = DEVICE_TOKEN
process.env.FX1_ACCOUNT_ID = ACCOUNT_ID
delete process.env.SHADOWCORE_COMMAND_CENTRE_ENABLED
for (const name of ["POSTGRES_URL", "DATABASE_URL", "DATABASE_URL_UNPOOLED", "POSTGRES_URL_NON_POOLING"]) {
  delete process.env[name]
}

type CapturedRequest = { url: URL; init?: RequestInit; headers: Headers; body: string }

function captureFetcher(responseFactory: (captured: CapturedRequest) => Response | Promise<Response>) {
  const requests: CapturedRequest[] = []
  const fetcher = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input))
    const headers = new Headers(init?.headers)
    const body = typeof init?.body === "string" ? init.body : ""
    const captured = { url, init, headers, body }
    requests.push(captured)
    return responseFactory(captured)
  }) as typeof fetch
  return { fetcher, requests }
}

function bodyOf(captured: CapturedRequest): Record<string, unknown> {
  return JSON.parse(captured.body) as Record<string, unknown>
}

function withoutKey(record: Record<string, unknown>, key: string): Record<string, unknown> {
  const copy = { ...record }
  delete copy[key]
  return copy
}

function verifyServiceSignature(captured: CapturedRequest): boolean {
  const signature = captured.headers.get("x-fx1-signature")
  if (!signature) return false
  const canonical = canonicalizeShadowcoreRequest({
    serviceId: "white-hacker",
    keyId: captured.headers.get("x-fx1-key-id") ?? "",
    method: captured.init?.method ?? "GET",
    originalUrl: captured.url.pathname,
    timestamp: captured.headers.get("x-fx1-timestamp") ?? "",
    nonce: captured.headers.get("x-fx1-nonce") ?? "",
    rawBody: Buffer.from(captured.body, "utf8"),
  })
  return verify(null, canonical, publicKey, Buffer.from(signature, "base64url"))
}

function verifyAssertion(captured: CapturedRequest, now: number) {
  const token = captured.headers.get(OWNER_ASSERTION_HEADER) ?? undefined
  return verifyOwnerSessionAssertion(token, {
    publicKeyPem,
    expectedKeyId: KEY_ID,
    expectedNonce: captured.headers.get("x-fx1-nonce") ?? "",
    requiredScope: "devices:read",
    now,
  })
}

/** Exact explicit V1 `command-centre/status` response of SHADOWCORE PR #14. */
function statusResponsePayload(requestId: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: SHADOWCORE_COMMAND_CENTRE_VERSION,
    requestId,
    status: "degraded",
    commands: ["verify-device"],
    checkedAt: "2026-12-26T10:00:00.000Z",
    ...overrides,
  }
}

/** Exact explicit V1 `command-centre/commands` response of SHADOWCORE PR #14. */
function commandResponsePayload(commandId: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: SHADOWCORE_COMMAND_CENTRE_VERSION,
    commandId,
    command: "verify-device",
    verified: true,
    outcome: "verified",
    reason: "Workstation matches the active owner grant.",
    checkedAt: "2026-12-26T10:05:00.000Z",
    ...overrides,
  }
}

/** Legacy deployment-only status snapshot that SHADOWCORE still returns for URL-versioned clients. */
function legacyStatusSnapshot(): Record<string, unknown> {
  return {
    overall: "degraded",
    mind: "unavailable",
    brain: "unavailable",
    providers: { deterministic: "available", ollama: "unavailable" },
    heart: "authorized",
    device: { enrolled: true, authorized: true },
    whiteHacker: "authenticated",
    ear: "unverified",
    eyes: "unverified",
    mouth: "unverified",
    sentinel: "unverified",
    recent: [{ timestamp: "2026-12-26T10:00:00.000Z", action: "centre:status", outcome: "success" }],
  }
}

function statusResponseFor(captured: CapturedRequest): Response {
  return Response.json(statusResponsePayload(String(bodyOf(captured).requestId)))
}

test("command-centre integration is disabled by default and readiness never leaks secrets", () => {
  const disabled = evaluateCommandCentreReadiness({ ...BASE_ENV, SHADOWCORE_COMMAND_CENTRE_ENABLED: undefined })
  assert.equal(disabled.readiness.enabled, false)
  assert.equal(disabled.readiness.state, "disabled")
  assert.equal(disabled.readiness.serviceChannel.configured, true)
  assert.equal(disabled.readiness.deviceCredential.valid, true)

  for (const value of ["", "false", "1", "yes", "enabled"]) {
    const readiness = evaluateCommandCentreReadiness({ ...BASE_ENV, SHADOWCORE_COMMAND_CENTRE_ENABLED: value })
    assert.equal(readiness.readiness.enabled, false, `flag ${JSON.stringify(value)} must not enable the adapter`)
    assert.equal(readiness.readiness.state, "disabled")
  }
  const trimmedFlag = evaluateCommandCentreReadiness({ ...BASE_ENV, SHADOWCORE_COMMAND_CENTRE_ENABLED: " TRUE " })
  assert.equal(trimmedFlag.readiness.enabled, true)
  assert.equal(trimmedFlag.readiness.state, "ready")

  const serialized = JSON.stringify(disabled.readiness)
  assert.equal(serialized.includes("BEGIN PRIVATE KEY"), false)
  assert.equal(serialized.includes(DEVICE_TOKEN), false)
  assert.equal(serialized.includes(KEY_ID), false)
})

test("readiness separates not_configured, configuration_error and ready states", () => {
  const unconfigured = evaluateCommandCentreReadiness({
    NODE_ENV: "production",
    SHADOWCORE_COMMAND_CENTRE_ENABLED: "true",
  })
  assert.equal(unconfigured.readiness.state, "not_configured")
  assert.deepEqual(unconfigured.readiness.missing, ["service_channel", "device_credentials"])

  const partialChannel = evaluateCommandCentreReadiness({
    NODE_ENV: "production",
    SHADOWCORE_COMMAND_CENTRE_ENABLED: "true",
    SHADOWCORE_ORIGIN: ORIGIN_URL,
  })
  assert.equal(partialChannel.readiness.state, "configuration_error")
  assert.equal(partialChannel.readiness.serviceChannel.anyPresent, true)
  assert.equal(partialChannel.readiness.serviceChannel.configured, false)

  const missingDevice = evaluateCommandCentreReadiness({
    ...BASE_ENV,
    FX1_DEVICE_ID: undefined,
    FX1_DEVICE_TOKEN: undefined,
  })
  assert.equal(missingDevice.readiness.state, "not_configured")
  assert.deepEqual(missingDevice.readiness.missing, ["device_credentials"])

  const invalidDevice = evaluateCommandCentreReadiness({ ...BASE_ENV, FX1_DEVICE_TOKEN: "too-short" })
  assert.equal(invalidDevice.readiness.state, "configuration_error")

  const ready = evaluateCommandCentreReadiness(BASE_ENV)
  assert.equal(ready.readiness.state, "ready")
  assert.deepEqual(ready.readiness.missing, [])
})

test("the contract is aligned with SHADOWCORE PR #14 explicit V1 and permits only verify-device", () => {
  assert.equal(COMMAND_CENTRE_CONTRACT.verifiedAgainstShadowcore, true)
  assert.equal(COMMAND_CENTRE_CONTRACT.status, "aligned_with_shadowcore_pr14")
  assert.equal(COMMAND_CENTRE_CONTRACT.verificationMethod, "source_and_fixture_alignment")
  assert.equal(COMMAND_CENTRE_CONTRACT.liveBackendVerified, false)
  assert.equal(COMMAND_CENTRE_CONTRACT.version, SHADOWCORE_COMMAND_CENTRE_VERSION)
  assert.equal(SHADOWCORE_COMMAND_CENTRE_VERSION, "FX1-COMMAND-CENTRE-V1")
  assert.deepEqual(COMMAND_CENTRE_CONTRACT.shadowcore, SHADOWCORE_COMMAND_CENTRE_PR)
  assert.equal(COMMAND_CENTRE_CONTRACT.shadowcore.pullRequest, 14)
  assert.equal(COMMAND_CENTRE_CONTRACT.shadowcore.commit, "71822210e867a0162bb809c8c42b929818ec1124")
  assert.equal(COMMAND_CENTRE_CONTRACT.requestEnvelope, "explicit_v1")
  assert.equal(COMMAND_CENTRE_CONTRACT.legacyEnvelopeSent, false)
  assert.equal(COMMAND_CENTRE_CONTRACT.legacyResponseAccepted, false)
  assert.equal(COMMAND_CENTRE_CONTRACT.targetDeviceIdTransmitted, true)
  assert.deepEqual([...COMMAND_CENTRE_CONTRACT.authorizedCommands], ["verify-device"])
  assert.deepEqual([...COMMAND_CENTRE_COMMANDS], ["verify-device"])
  assert.deepEqual([...COMMAND_CENTRE_OUTCOMES], ["verified", "rejected"])
  assert.equal(COMMAND_CENTRE_CONTRACT.endpoints.status.path, "/api/integrations/white-hacker/v1/command-centre/status")
  assert.equal(COMMAND_CENTRE_CONTRACT.endpoints.commands.path, "/api/integrations/white-hacker/v1/command-centre/commands")
  assert.equal(COMMAND_CENTRE_CONTRACT.endpoints.status.rateLimitPerMinute, 30)
  assert.equal(COMMAND_CENTRE_CONTRACT.endpoints.commands.rateLimitPerMinute, 5)
  assert.equal(COMMAND_CENTRE_CONTRACT.ownerScope, "devices:read")
  assert.equal(COMMAND_CENTRE_CONTRACT.statusPermission, "service:status:read")
  assert.equal(COMMAND_CENTRE_CONTRACT.physicalConnectivity, "not_verified")
  assert.equal(isCommandCentreCommand("verify-device"), true)
  assert.equal(isCommandCentreCommand("shell-exec"), false)
  assert.equal(isCommandCentreCommand(undefined), false)
  assert.equal(isFreshAuthPurpose("command_centre:verify_device"), true)
})

test("status probe sends the exact explicit V1 body and validates the echoed response", async () => {
  const now = Date.now()
  const { fetcher, requests } = captureFetcher(statusResponseFor)
  const result = await fetchCommandCentreStatus({ env: BASE_ENV, ownerSession: OWNER_SESSION, fetcher, now: () => now })
  assert.equal(result.state, "verified")
  if (result.state !== "verified") return

  assert.equal(requests.length, 1)
  const captured = requests[0]
  const body = bodyOf(captured)
  assert.equal(body.version, SHADOWCORE_COMMAND_CENTRE_VERSION)
  assert.match(String(body.requestId), UUID_RE)

  assert.equal(result.version, SHADOWCORE_COMMAND_CENTRE_VERSION)
  assert.equal(result.requestId, body.requestId)
  assert.equal(typeof body.requestId, "string")
  assert.equal(result.status, "degraded")
  assert.deepEqual(result.commands, ["verify-device"])
  assert.equal(result.checkedAt, "2026-12-26T10:00:00.000Z")
  assert.deepEqual(result.verification, {
    shadowcoreHeartAuthorization: "authorized",
    deploymentCredentialVerification: "verified",
    physicalConnectivity: COMMAND_CENTRE_PHYSICAL_CONNECTIVITY,
  })
  // The status probe has no target verification fact.
  assert.equal("targetDeviceVerification" in result.verification, false)

  assert.equal(captured.url.origin, ORIGIN_URL)
  assert.equal(captured.url.pathname, "/api/integrations/white-hacker/v1/command-centre/status")
  assert.equal(captured.init?.method, "POST")
  assert.equal(captured.init?.redirect, "error")
  assert.equal(captured.headers.get("x-fx1-service-id"), "white-hacker")
  assert.equal(captured.headers.get("x-fx1-key-id"), KEY_ID)
  assert.match(captured.headers.get("x-fx1-timestamp") ?? "", /^\d{10}$/)
  assert.match(captured.headers.get("x-fx1-nonce") ?? "", /^[A-Za-z0-9_-]{22,128}$/)
  assert.equal(verifyServiceSignature(captured), true)

  // A tampered body no longer matches the service signature.
  const tampered = { ...captured, body: `${captured.body} ` }
  assert.equal(verifyServiceSignature(tampered), false)

  const claims = verifyAssertion(captured, now)
  assert.ok(claims)
  assert.equal(claims.sessionRef, SESSION_REF)
  assert.equal(claims.accountId, ACCOUNT_ID)
  assert.equal(claims.deviceId, FX1_DEVICE_ID)
  assert.deepEqual(claims.scopes, ["devices:read"])
  assert.equal(claims.expiresAt - claims.issuedAt, 60)

  // Exact explicit V1 allowlist for status.
  assert.deepEqual(Object.keys(body).sort(), ["accountId", "deviceId", "deviceToken", "requestId", "version"])
  assert.equal(body.accountId, claims.accountId)
  // deviceId is the calling deployment identity; status never names a target.
  assert.equal(body.deviceId, FX1_DEVICE_ID)
  assert.equal(body.deviceToken, DEVICE_TOKEN)
  assert.equal("targetDeviceId" in body, false)

  const serializedResult = JSON.stringify(result)
  assert.equal(serializedResult.includes(DEVICE_TOKEN), false)
  assert.equal(serializedResult.includes(KEY_ID), false)
  assert.equal(serializedResult.includes(claims.jti), false)
})

test("owner assertion expiry, request-id freshness and replay are rejected", async () => {
  const now = Date.parse("2026-12-26T10:00:00.000Z")
  const { fetcher, requests } = captureFetcher(statusResponseFor)
  const first = await fetchCommandCentreStatus({ env: BASE_ENV, ownerSession: OWNER_SESSION, fetcher, now: () => now })
  const second = await fetchCommandCentreStatus({ env: BASE_ENV, ownerSession: OWNER_SESSION, fetcher, now: () => now + 1_000 })
  assert.equal(first.state, "verified")
  assert.equal(second.state, "verified")
  assert.equal(requests.length, 2)

  const [a, b] = requests
  assert.notEqual(a.headers.get("x-fx1-nonce"), b.headers.get("x-fx1-nonce"))
  assert.notEqual(a.headers.get("x-fx1-signature"), b.headers.get("x-fx1-signature"))
  assert.notEqual(a.headers.get(OWNER_ASSERTION_HEADER), b.headers.get(OWNER_ASSERTION_HEADER))
  assert.equal(verifyAssertion(a, now) !== null, true)
  assert.equal(verifyAssertion(b, now + 1_000) !== null, true)

  // Each explicit V1 call carries a new requestId, so the signed bodies differ too.
  const bodyA = bodyOf(a)
  const bodyB = bodyOf(b)
  assert.match(String(bodyA.requestId), UUID_RE)
  assert.match(String(bodyB.requestId), UUID_RE)
  assert.notEqual(bodyA.requestId, bodyB.requestId)
  assert.notEqual(a.body, b.body)

  // Expired: the 60-second assertion is no longer accepted after its deadline.
  assert.equal(verifyAssertion(a, now + 61_000), null)
  // Replayed against another request nonce.
  const tokenA = a.headers.get(OWNER_ASSERTION_HEADER) ?? undefined
  assert.equal(verifyOwnerSessionAssertion(tokenA, {
    publicKeyPem,
    expectedKeyId: KEY_ID,
    expectedNonce: b.headers.get("x-fx1-nonce") ?? "",
    requiredScope: "devices:read",
    now,
  }), null)
  // Replaying a signed body against a different nonce still breaks the signature.
  assert.equal(verifyServiceSignature({ ...a, body: `${a.body} ` }), false)
})

test("status contract mismatches and upstream failures map to strict states", async () => {
  const now = Date.now()
  const mismatchPayloads: Array<(requestId: string) => unknown> = [
    // Legacy deployment-only snapshot shape is rejected for a V1 request.
    () => legacyStatusSnapshot(),
    // Legacy provisional shape is also rejected.
    (requestId) => ({ version: SHADOWCORE_COMMAND_CENTRE_VERSION, requestId, status: "available", commands: ["verify-device"], checkedAt: "2026-12-26T10:00:00.000Z", overall: "degraded" }),
    (requestId) => statusResponsePayload(requestId, { version: "v2" }),
    (requestId) => statusResponsePayload(requestId, { requestId: "00000000-0000-4000-8000-000000000000" }),
    (requestId) => statusResponsePayload(requestId, { status: "unavailable" }),
    (requestId) => statusResponsePayload(requestId, { status: "ready" }),
    (requestId) => statusResponsePayload(requestId, { commands: [] }),
    (requestId) => statusResponsePayload(requestId, { commands: ["verify-device", "verify-device"] }),
    (requestId) => statusResponsePayload(requestId, { commands: ["shell"] }),
    (requestId) => statusResponsePayload(requestId, { commands: "verify-device" }),
    (requestId) => statusResponsePayload(requestId, { checkedAt: "not-a-date" }),
    (requestId) => statusResponsePayload(requestId, { checkedAt: "2026-12-26T10:00:00Z" }),
    (requestId) => statusResponsePayload(requestId, { extra: true }),
    (requestId) => withoutKey(statusResponsePayload(requestId), "requestId"),
    () => ["not", "an", "object"],
  ]
  for (const [index, factory] of mismatchPayloads.entries()) {
    const { fetcher } = captureFetcher((captured) =>
      Response.json(factory(String(bodyOf(captured).requestId)) as object),
    )
    const result = await fetchCommandCentreStatus({ env: BASE_ENV, ownerSession: OWNER_SESSION, fetcher, now: () => now })
    assert.equal(result.state, "contract_mismatch", `mismatch payload ${index}`)
  }

  // An `available` status in the canonical V1 shape is accepted.
  {
    const { fetcher } = captureFetcher((captured) =>
      Response.json(statusResponsePayload(String(bodyOf(captured).requestId), { status: "available" })),
    )
    const available = await fetchCommandCentreStatus({ env: BASE_ENV, ownerSession: OWNER_SESSION, fetcher, now: () => now })
    assert.equal(available.state, "verified")
    if (available.state === "verified") assert.equal(available.status, "available")
  }

  const { fetcher: invalidJson } = captureFetcher(() => new Response("<html>nope</html>", { status: 200 }))
  assert.equal((await fetchCommandCentreStatus({ env: BASE_ENV, ownerSession: OWNER_SESSION, fetcher: invalidJson })).state, "contract_mismatch")

  const statusCases: Array<[number | Error, string, Record<string, unknown>?]> = [
    [401, "authentication_failed"],
    [403, "permission_denied"],
    [404, "endpoint_not_found"],
    [400, "invalid_request"],
    [426, "configuration_error"],
    [429, "rate_limited"],
    [503, "service_unavailable", { reason: "http_503" }],
    [504, "service_unavailable", { reason: "timeout" }],
    [500, "upstream_error", { status: 500 }],
    [418, "request_rejected", { status: 418 }],
  ]
  for (const [status, expected, extra] of statusCases) {
    const { fetcher } = captureFetcher(() => new Response("{}", { status: status as number }))
    const result = await fetchCommandCentreStatus({ env: BASE_ENV, ownerSession: OWNER_SESSION, fetcher })
    assert.equal(result.state, expected, `HTTP ${status}`)
    if (extra) assert.deepEqual(result, { state: expected, ...extra })
  }

  const timeout = Object.assign(new Error("timed out"), { name: "TimeoutError" })
  const { fetcher: throwsTimeout } = captureFetcher(() => { throw timeout })
  assert.deepEqual(
    await fetchCommandCentreStatus({ env: BASE_ENV, ownerSession: OWNER_SESSION, fetcher: throwsTimeout }),
    { state: "service_unavailable", reason: "timeout" },
  )
  const { fetcher: throwsNetwork } = captureFetcher(() => { throw new Error("connection refused") })
  assert.deepEqual(
    await fetchCommandCentreStatus({ env: BASE_ENV, ownerSession: OWNER_SESSION, fetcher: throwsNetwork }),
    { state: "service_unavailable", reason: "network_failure" },
  )

  for (const state of ["contract_mismatch", "authentication_failed", "permission_denied", "service_unavailable", "rate_limited"] as const) {
    assert.ok(COMMAND_CENTRE_FAILURE_STATUS[state] >= 400)
  }
})

test("disabled, unconfigured and owner-session-less status probes send nothing", async () => {
  const now = Date.now()
  const { fetcher, requests } = captureFetcher(statusResponseFor)
  assert.deepEqual(
    await fetchCommandCentreStatus({ env: DISABLED_ENV, ownerSession: OWNER_SESSION, fetcher, now: () => now }),
    { state: "disabled" },
  )
  assert.deepEqual(
    await fetchCommandCentreStatus({ env: { ...BASE_ENV, SHADOWCORE_ORIGIN: undefined, SHADOWCORE_SERVICE_KEY_ID: undefined, SHADOWCORE_SERVICE_PRIVATE_KEY: undefined }, ownerSession: OWNER_SESSION, fetcher }),
    { state: "not_configured" },
  )
  assert.deepEqual(
    await fetchCommandCentreStatus({ env: BASE_ENV, fetcher, now: () => now }),
    { state: "configuration_error" },
  )
  assert.equal(requests.length, 0)
})

test("verify-device sends the explicit V1 body with targetDeviceId and echoes commandId", async () => {
  const now = Date.now()
  let capturedBody: Record<string, unknown> = {}
  const { fetcher, requests } = captureFetcher((captured) => {
    capturedBody = bodyOf(captured)
    return Response.json(commandResponsePayload(String(capturedBody.commandId)))
  })

  const result = await sendCommandCentreCommand(
    { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
    { env: BASE_ENV, fetcher, now: () => now },
  )
  assert.equal(result.state, "accepted")
  if (result.state !== "accepted") return
  assert.equal(result.version, SHADOWCORE_COMMAND_CENTRE_VERSION)
  assert.equal(result.command, "verify-device")
  assert.equal(result.commandId, capturedBody.commandId)
  assert.equal(result.outcome, "verified")
  assert.equal(result.verified, true)
  assert.equal(result.reason, "Workstation matches the active owner grant.")
  assert.equal(result.checkedAt, "2026-12-26T10:05:00.000Z")
  assert.deepEqual(result.verification, {
    shadowcoreHeartAuthorization: "authorized",
    deploymentCredentialVerification: "verified",
    targetDeviceVerification: "verified",
    physicalConnectivity: COMMAND_CENTRE_PHYSICAL_CONNECTIVITY,
  })

  assert.equal(requests.length, 1)
  const request = requests[0]
  assert.equal(request.url.pathname, "/api/integrations/white-hacker/v1/command-centre/commands")
  assert.equal(request.init?.method, "POST")
  assert.equal(verifyServiceSignature(request), true)
  const claims = verifyAssertion(request, now)
  assert.ok(claims)
  assert.equal(claims.deviceId, FX1_DEVICE_ID)

  // Exact explicit V1 allowlist for commands. The target device identity is transmitted.
  assert.deepEqual(
    Object.keys(capturedBody).sort(),
    ["accountId", "command", "commandId", "deviceId", "deviceToken", "targetDeviceId", "version"],
  )
  assert.equal(capturedBody.version, SHADOWCORE_COMMAND_CENTRE_VERSION)
  assert.match(String(capturedBody.commandId), UUID_RE)
  assert.equal(capturedBody.command, "verify-device")
  assert.equal(capturedBody.accountId, ACCOUNT_ID)
  // deviceId / deviceToken are the calling deployment credential.
  assert.equal(capturedBody.deviceId, FX1_DEVICE_ID)
  assert.equal(capturedBody.deviceToken, DEVICE_TOKEN)
  // targetDeviceId is the selected WHITE HACKER workstation, never the caller device.
  assert.equal(capturedBody.targetDeviceId, LOCAL_DEVICE_ID)
  assert.notEqual(capturedBody.targetDeviceId, capturedBody.deviceId)

  const serialized = JSON.stringify(result)
  assert.equal(serialized.includes(DEVICE_TOKEN), false)
  assert.equal(serialized.includes(LOCAL_DEVICE_ID), false)
  assert.equal(serialized.includes("BEGIN PRIVATE KEY"), false)
})

test("verify-device correlates the supplied commandId and treats a rejected target as target_rejected", async () => {
  const commandId = "11111111-1111-4111-8111-111111111111"
  let capturedBody: Record<string, unknown> = {}
  const { fetcher, requests } = captureFetcher((captured) => {
    capturedBody = bodyOf(captured)
    return Response.json(commandResponsePayload(String(capturedBody.commandId), {
      verified: false,
      outcome: "rejected",
      reason: "Target not authorized.",
    }))
  })
  const result = await sendCommandCentreCommand(
    { command: "verify-device", commandId, targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
    { env: BASE_ENV, fetcher },
  )
  assert.equal(requests.length, 1)
  assert.equal(capturedBody.commandId, commandId)
  assert.equal(capturedBody.targetDeviceId, LOCAL_DEVICE_ID)
  assert.equal(result.state, "target_rejected")
  if (result.state !== "target_rejected") return
  assert.equal(result.commandId, commandId)
  assert.equal(result.command, "verify-device")
  assert.equal(result.outcome, "rejected")
  assert.equal(result.verified, false)
  assert.equal(result.reason, "Target not authorized.")
  assert.equal("verification" in result, false)
})

test("command allowlist and target validation reject requests before anything is signed", async () => {
  let calls = 0
  const fetcher = (async () => { calls += 1; return Response.json({}) }) as unknown as typeof fetch
  for (const command of ["shell", "devices:manage", "", null, 42]) {
    assert.deepEqual(
      await sendCommandCentreCommand({ command, targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION }, { env: BASE_ENV, fetcher }),
      { state: "unsupported_command" },
    )
  }
  // SHADOWCORE requires a UUID (version nibble 1-8, variant 8/9/a/b) for targetDeviceId.
  for (const targetDeviceId of [
    "bad id",
    "",
    "x".repeat(200),
    null,
    7,
    "44444444-4444-0444-8444-444444444444",
    "44444444-4444-4444-0444-444444444444",
    "44444444-4444-4444-8444-44444444444Z",
    "pc",
  ]) {
    assert.deepEqual(
      await sendCommandCentreCommand({ command: "verify-device", targetDeviceId, ownerSession: OWNER_SESSION }, { env: BASE_ENV, fetcher }),
      { state: "invalid_target" },
    )
  }
  assert.deepEqual(
    await sendCommandCentreCommand({ command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION }, { env: DISABLED_ENV, fetcher }),
    { state: "disabled" },
  )
  assert.deepEqual(
    await sendCommandCentreCommand({ command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID }, { env: BASE_ENV, fetcher }),
    { state: "configuration_error" },
  )
  assert.deepEqual(
    await sendCommandCentreCommand({ command: "verify-device", commandId: "bad-id", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION }, { env: BASE_ENV, fetcher }),
    { state: "configuration_error" },
  )
  assert.equal(calls, 0)
})

test("command responses outside the exact explicit V1 shape are contract mismatches", async () => {
  const badResponses: Array<(commandId: string) => unknown> = [
    // Legacy deployment-only shape (confirms only the caller) is rejected.
    () => ({ command: "verify-device", verified: true }),
    () => ({ command: "verify-device", verified: false }),
    () => ({ command: "other-command", verified: true }),
    // Echo mismatches.
    () => commandResponsePayload("00000000-0000-4000-8000-000000000000"),
    (commandId) => commandResponsePayload(commandId, { command: "other-command" }),
    (commandId) => commandResponsePayload(commandId, { version: "v2" }),
    // Outcome / verified must agree.
    (commandId) => commandResponsePayload(commandId, { verified: true, outcome: "rejected" }),
    (commandId) => commandResponsePayload(commandId, { verified: false, outcome: "verified" }),
    (commandId) => commandResponsePayload(commandId, { verified: "yes" }),
    (commandId) => commandResponsePayload(commandId, { outcome: "pending" }),
    // Malformed fixed text/timestamp and field set.
    (commandId) => commandResponsePayload(commandId, { reason: "" }),
    (commandId) => commandResponsePayload(commandId, { reason: "bad\u0000reason" }),
    (commandId) => commandResponsePayload(commandId, { reason: "x".repeat(201) }),
    (commandId) => commandResponsePayload(commandId, { checkedAt: "not-a-date" }),
    (commandId) => commandResponsePayload(commandId, { extra: true }),
    (commandId) => withoutKey(commandResponsePayload(commandId), "reason"),
    () => ["verify-device", true],
  ]
  for (const [index, factory] of badResponses.entries()) {
    const { fetcher } = captureFetcher((captured) => {
      const commandId = String(bodyOf(captured).commandId)
      return Response.json(factory(commandId) as object)
    })
    const result = await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
      { env: BASE_ENV, fetcher },
    )
    assert.equal(result.state, "contract_mismatch", `bad response ${index}`)
  }

  const { fetcher: forbidden } = captureFetcher(() => new Response("{}", { status: 403 }))
  assert.deepEqual(
    await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
      { env: BASE_ENV, fetcher: forbidden },
    ),
    { state: "permission_denied" },
  )
  const { fetcher: missing } = captureFetcher(() => new Response("{}", { status: 404 }))
  assert.deepEqual(
    await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
      { env: BASE_ENV, fetcher: missing },
    ),
    { state: "endpoint_not_found" },
  )
})

test("HEART permission checks require devices:read and carry a matching owner assertion", async () => {
  const now = Date.now()
  const { fetcher: deniedFetcher, requests: deniedRequests } = captureFetcher(() => Response.json({
    authenticated: true,
    serviceId: "white-hacker",
    keyId: KEY_ID,
    permissions: ["service:verify", "service:status:read"],
  }))
  const denied = await verifyShadowcoreHeartAuthorization("devices:read", {
    env: BASE_ENV,
    ownerSession: OWNER_SESSION,
    fetcher: deniedFetcher,
    now: () => now,
  })
  assert.equal(denied.state, "permission_denied")
  assert.equal(deniedRequests.length, 1)
  assert.equal(deniedRequests[0].url.pathname, "/api/integrations/white-hacker/v1/auth/verify")
  const deniedClaims = verifyAssertion(deniedRequests[0], now)
  assert.ok(deniedClaims)
  assert.deepEqual(deniedClaims.scopes, ["devices:read"])

  const { fetcher: grantedFetcher } = captureFetcher(() => Response.json({
    authenticated: true,
    serviceId: "white-hacker",
    keyId: KEY_ID,
    permissions: ["service:verify", "devices:read"],
  }))
  const granted = await verifyShadowcoreHeartAuthorization("devices:read", {
    env: BASE_ENV,
    ownerSession: OWNER_SESSION,
    fetcher: grantedFetcher,
    now: () => now,
  })
  assert.equal(granted.state, "verified")
  if (granted.state === "verified") assert.deepEqual(granted.permissions, ["service:verify", "devices:read"])
})

test("command targets stay account-scoped and require an active owner-authorized device", () => {
  const device = { id: LOCAL_DEVICE_ID, ownerEmail: OWNER_EMAIL, status: "authorized", revokedAt: null }
  const allowed = evaluateCommandCentreTarget({ ownerEmail: OWNER_EMAIL, device })
  assert.deepEqual(allowed, { allowed: true, deviceId: LOCAL_DEVICE_ID })
  assert.equal(evaluateCommandCentreTarget({ ownerEmail: OWNER_EMAIL.toUpperCase(), device }).allowed, true)

  const cases: Array<[Parameters<typeof evaluateCommandCentreTarget>[0]["device"], string]> = [
    [null, "device_not_found"],
    [undefined, "device_not_found"],
    [{ ...device, ownerEmail: "someone-else@white-hacker.example.test" }, "cross_account"],
    [{ ...device, status: "revoked" }, "device_revoked"],
    [{ ...device, revokedAt: "2026-12-26T09:00:00.000Z" }, "device_revoked"],
    [{ ...device, status: "awaiting_pairing" }, "device_not_authorized"],
    [{ ...device, status: "paired" }, "device_not_authorized"],
  ]
  for (const [candidate, code] of cases) {
    const result = evaluateCommandCentreTarget({ ownerEmail: OWNER_EMAIL, device: candidate })
    assert.equal(result.allowed, false, `expected denial ${code}`)
    if (!result.allowed) assert.equal(result.code, code)
  }
})

test("owner recognition fails closed for a non-owner or expired session", () => {
  const now = Date.now()
  const notOwner = recognizeOwner({
    now,
    session: { email: "impostor@example.test", reference: SESSION_REF, expiresAt: now + 60_000, deviceId: null },
  })
  assert.equal(notOwner.recognized, false)
  assert.equal(notOwner.state, "not_owner")
  const expired = recognizeOwner({
    now,
    session: { email: OWNER_EMAIL, reference: SESSION_REF, expiresAt: now - 1_000, deviceId: null },
  })
  assert.equal(expired.recognized, false)
  assert.equal(expired.state, "session_expired")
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

test("command-centre routes reject anonymous and cross-origin callers", async () => {
  const anonymousGet = await commandCentreGet(request("/api/shadowcore/command-centre"))
  assert.equal(anonymousGet.status, 401)
  const crossOriginGet = await commandCentreGet(request("/api/shadowcore/command-centre", { headers: { origin: "https://attacker.example" } }))
  assert.equal(crossOriginGet.status, 403)

  const body = JSON.stringify({ command: "verify-device", deviceId: LOCAL_DEVICE_ID })
  const anonymousPost = await commandCentrePost(request("/api/shadowcore/command-centre", {
    method: "POST", headers: { "content-type": "application/json" }, body,
  }))
  assert.equal(anonymousPost.status, 401)
  const token = await createAdminSession(OWNER_EMAIL)
  const crossOriginPost = await commandCentrePost(request("/api/shadowcore/command-centre", {
    method: "POST", cookie: token, headers: { origin: "https://attacker.example", "content-type": "application/json" }, body,
  }))
  assert.equal(crossOriginPost.status, 403)
})

test("disabled-by-default portal GET reports the aligned explicit V1 contract without calling SHADOWCORE", async () => {
  const token = await createAdminSession(OWNER_EMAIL)
  const originalFetch = globalThis.fetch
  let fetchCalls = 0
  globalThis.fetch = (async () => { fetchCalls += 1; throw new Error("SHADOWCORE must not be contacted while disabled") }) as typeof fetch
  try {
    const response = await commandCentreGet(request("/api/shadowcore/command-centre", { cookie: token }))
    assert.equal(response.status, 200)
    assert.equal(response.headers.get("cache-control"), "no-store")
    const body = await response.json() as Record<string, unknown>
    assert.equal(body.enabled, false)
    assert.equal(body.state, "disabled")
    assert.equal(body.status, null)
    assert.deepEqual(body.permittedCommands, ["verify-device"])
    assert.equal(body.ownerScope, "devices:read")
    const contract = body.contract as Record<string, unknown>
    assert.equal(contract.verifiedAgainstShadowcore, true)
    assert.equal(contract.status, "aligned_with_shadowcore_pr14")
    assert.equal(contract.liveBackendVerified, false)
    assert.equal(contract.requestEnvelope, "explicit_v1")
    assert.equal(contract.legacyEnvelopeSent, false)
    assert.equal(contract.legacyResponseAccepted, false)
    assert.equal(contract.targetDeviceIdTransmitted, true)
    assert.equal(contract.physicalConnectivity, "not_verified")
    const serialized = JSON.stringify(body)
    assert.equal(serialized.includes("BEGIN PRIVATE KEY"), false)
    assert.equal(serialized.includes(DEVICE_TOKEN), false)
    assert.equal(fetchCalls, 0)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("enabled portal GET performs one signed explicit V1 status probe and returns the sanitized result", async () => {
  const token = await createAdminSession(OWNER_EMAIL)
  const originalFetch = globalThis.fetch
  const originalFlag = process.env.SHADOWCORE_COMMAND_CENTRE_ENABLED
  const { fetcher, requests } = captureFetcher(statusResponseFor)
  process.env.SHADOWCORE_COMMAND_CENTRE_ENABLED = "true"
  globalThis.fetch = fetcher
  try {
    const response = await commandCentreGet(request("/api/shadowcore/command-centre", { cookie: token }))
    assert.equal(response.status, 200)
    const body = await response.json() as {
      enabled: boolean
      state: string
      status: {
        state: string
        version: string
        requestId: string
        status: string
        commands: string[]
        checkedAt: string
        verification: { physicalConnectivity: string; targetDeviceVerification?: string }
      } | null
    }
    assert.equal(body.enabled, true)
    assert.equal(body.state, "verified")
    assert.equal(body.status?.state, "verified")
    assert.equal(body.status?.version, SHADOWCORE_COMMAND_CENTRE_VERSION)
    assert.equal(body.status?.status, "degraded")
    assert.deepEqual(body.status?.commands, ["verify-device"])
    assert.equal(body.status?.verification.physicalConnectivity, "not_verified")
    assert.equal(body.status?.verification.targetDeviceVerification, undefined)
    assert.equal(requests.length, 1)
    assert.equal(requests[0].url.pathname, "/api/integrations/white-hacker/v1/command-centre/status")
    assert.equal(verifyServiceSignature(requests[0]), true)
    assert.equal(body.status?.requestId, bodyOf(requests[0]).requestId)
    const details = await getAdminSessionDetails(token)
    assert.ok(details)
    const claims = verifyAssertion(requests[0], Date.now())
    assert.ok(claims)
    assert.equal(claims.sessionRef, details.reference)
    assert.equal(claims.accountId, ACCOUNT_ID)
    assert.equal(JSON.stringify(body).includes(DEVICE_TOKEN), false)
  } finally {
    globalThis.fetch = originalFetch
    if (originalFlag === undefined) delete process.env.SHADOWCORE_COMMAND_CENTRE_ENABLED
    else process.env.SHADOWCORE_COMMAND_CENTRE_ENABLED = originalFlag
  }
})

test("command POST validates input, enforces disabled state and requires fresh owner authorization", async () => {
  const token = await createAdminSession(OWNER_EMAIL)
  const originalFetch = globalThis.fetch
  let fetchCalls = 0
  globalThis.fetch = (async () => { fetchCalls += 1; throw new Error("unexpected SHADOWCORE call") }) as typeof fetch
  try {
    const post = (body: Record<string, unknown>, headers: Record<string, string> = {}) => commandCentrePost(request("/api/shadowcore/command-centre", {
      method: "POST",
      cookie: token,
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    }))

    const unsupported = await post({ command: "shell", deviceId: LOCAL_DEVICE_ID })
    assert.equal(unsupported.status, 400)
    const unsupportedBody = await unsupported.json() as { permittedCommands: string[] }
    assert.deepEqual(unsupportedBody.permittedCommands, ["verify-device"])

    const badDevice = await post({ command: "verify-device", deviceId: "not-a-uuid" })
    assert.equal(badDevice.status, 400)

    // A browser-supplied owner identity or account is never accepted as input.
    const injected = await post({ command: "verify-device", deviceId: "not-a-uuid", ownerEmail: "attacker@example.test", accountId: ACCOUNT_ID })
    assert.equal(injected.status, 400)

    const disabled = await post({ command: "verify-device", deviceId: LOCAL_DEVICE_ID })
    assert.equal(disabled.status, 503)
    const disabledBody = await disabled.json() as { ok: boolean; state: string; error: string }
    assert.equal(disabledBody.ok, false)
    assert.equal(disabledBody.state, "disabled")
    assert.match(disabledBody.error, /disabled/i)

    const originalFlag = process.env.SHADOWCORE_COMMAND_CENTRE_ENABLED
    process.env.SHADOWCORE_COMMAND_CENTRE_ENABLED = "true"
    try {
      const withoutFreshAuth = await post({ command: "verify-device", deviceId: LOCAL_DEVICE_ID })
      assert.equal(withoutFreshAuth.status, 403)
      assert.equal(withoutFreshAuth.headers.get("x-fx1-reauth-required"), "command_centre:verify_device")
      const reauthBody = await withoutFreshAuth.json() as { reauthRequired: boolean; purpose: string }
      assert.equal(reauthBody.reauthRequired, true)
      assert.equal(reauthBody.purpose, "command_centre:verify_device")

      // A fresh grant minted for a different purpose cannot authorize the command.
      const details = await getAdminSessionDetails(token)
      assert.ok(details)
      const wrongPurpose = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "device:revoke" })
      assert.ok(wrongPurpose)
      const wrongGrant = await post({ command: "verify-device", deviceId: LOCAL_DEVICE_ID }, { [OWNER_REAUTH_HEADER]: wrongPurpose.grant })
      assert.equal(wrongGrant.status, 403)

      // Correct fresh grant passes authorization; the missing device registry stops the flow before any SHADOWCORE request.
      const grant = issueOwnerFreshAuthGrant({ sessionReference: details.reference, purpose: "command_centre:verify_device" })
      assert.ok(grant)
      const registryUnavailable = await post({ command: "verify-device", deviceId: LOCAL_DEVICE_ID }, { [OWNER_REAUTH_HEADER]: grant.grant })
      assert.equal(registryUnavailable.status, 503)
      const registryBody = await registryUnavailable.json() as { error: string }
      assert.match(registryBody.error, /Device registry is temporarily unavailable/)
    } finally {
      if (originalFlag === undefined) delete process.env.SHADOWCORE_COMMAND_CENTRE_ENABLED
      else process.env.SHADOWCORE_COMMAND_CENTRE_ENABLED = originalFlag
    }
    assert.equal(fetchCalls, 0)
  } finally {
    globalThis.fetch = originalFetch
  }
})
