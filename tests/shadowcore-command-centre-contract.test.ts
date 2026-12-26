import test from "node:test"
import assert from "node:assert/strict"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import { generateKeyPairSync, randomBytes, sign, verify } from "node:crypto"
import {
  COMMAND_CENTRE_COMMANDS_PATH,
  COMMAND_CENTRE_STATUS_PATH,
  callShadowcoreCommandCentre,
  canonicalizeShadowcoreRequest,
  type ClientOptions,
} from "../lib/shadowcore-client.ts"
import {
  OWNER_ASSERTION_HEADER,
  createOwnerSessionAssertion,
  verifyOwnerSessionAssertion,
} from "../lib/owner-session-assertion.ts"
import {
  fetchCommandCentreStatus,
  sendCommandCentreCommand,
} from "../lib/shadowcore-command-centre.ts"

/**
 * Contract tests against a fixture server that mirrors SHADOWCORE PR #14
 * `server/commandCentre.ts` @ 4d2c19d4833c3786f6a5c004acfb1bc5bb4f5714:
 *  - POST application/json, exact body field allowlist, no query
 *  - FX1-SERVICE-REQUEST-V1 signature + replay rejection (401)
 *  - X-FX1-Owner-Assertion devices:read (403)
 *  - per-key fixed-minute rate limits (429 + Retry-After)
 *  - status requires service:status:read (403)
 *  - exact response bodies (no version, requestId, commandId, checkedAt)
 */

const LOCAL_DEVICE_ID = "44444444-4444-4444-8444-444444444444"
const FX1_DEVICE_ID = "55555555-5555-4555-8555-555555555555"
const ACCOUNT_ID = `fx1_${"c".repeat(64)}`
const SESSION_REF = "b".repeat(24)
const KEY_ID = "white-hacker-contract"
const DEVICE_TOKEN = "D".repeat(43)
const OTHER_DEVICE_TOKEN = "E".repeat(43)
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,128}$/

const { privateKey, publicKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()

const OWNER_SESSION = { sessionReference: SESSION_REF, accountId: ACCOUNT_ID, deviceId: FX1_DEVICE_ID }
const ASSERTION_ENV = { SHADOWCORE_SERVICE_KEY_ID: KEY_ID, SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem }

type FixtureRequest = {
  path: string
  body: Record<string, unknown>
  keys: string[]
  assertionScopes: string[] | null
  assertionNonce: string | null
}

type FixtureOptions = {
  /** Whether the key holds service:status:read (status route). */
  statusPermission?: boolean
  /** Credential the fixture accepts for accountId/deviceId/deviceToken. */
  deviceToken?: string
  statusLimitPerMinute?: number
  commandLimitPerMinute?: number
  statusResponse?: () => unknown
  commandResponse?: () => unknown
}

const PR14_STATUS_SNAPSHOT = {
  overall: "degraded",
  mind: "unavailable",
  brain: "unavailable",
  providers: {
    deterministic: "available",
    ollama: "unavailable",
    gemini: "disabled",
    openai: "disabled",
    anthropic: "disabled",
    cerebras: "disabled",
    altare: "disabled",
  },
  heart: "authorized",
  device: { enrolled: true, authorized: true },
  whiteHacker: "authenticated",
  ear: "unverified",
  eyes: "unverified",
  mouth: "unverified",
  sentinel: "unverified",
  recent: [
    { timestamp: "2026-12-26T10:00:00.000Z", action: "centre:status", outcome: "success" },
    { timestamp: "2026-12-26T10:01:00.000Z", action: "heart:devices:read", outcome: "allowed" },
  ],
}

function readBody(request: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    request.on("data", (chunk: Buffer) => chunks.push(chunk))
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
    request.on("error", reject)
  })
}

async function startFixture(options: FixtureOptions = {}) {
  const requests: FixtureRequest[] = []
  const usedNonces = new Set<string>()
  const counts = { status: { count: 0, reset: 0 }, commands: { count: 0, reset: 0 } }
  const statusLimit = options.statusLimitPerMinute ?? 30
  const commandLimit = options.commandLimitPerMinute ?? 5
  const acceptedToken = options.deviceToken ?? DEVICE_TOKEN
  const statusPermission = options.statusPermission ?? true

  const server = createServer(async (request: IncomingMessage, response: ServerResponse) => {
    const reply = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      response.writeHead(status, { "content-type": "application/json", ...headers })
      response.end(JSON.stringify(body))
    }
    const path = (request.url ?? "").split("?")[0]
    const isStatus = path === COMMAND_CENTRE_STATUS_PATH
    const isCommands = path === COMMAND_CENTRE_COMMANDS_PATH
    if (!isStatus && !isCommands) return reply(404, { error: "Command Centre request rejected." })

    const headers = request.headers
    const serviceId = String(headers["x-fx1-service-id"] ?? "")
    const keyId = String(headers["x-fx1-key-id"] ?? "")
    const timestamp = String(headers["x-fx1-timestamp"] ?? "")
    const nonce = String(headers["x-fx1-nonce"] ?? "")
    const signature = String(headers["x-fx1-signature"] ?? "")
    const rawBody = await readBody(request)

    // serviceAuth: FX1-SERVICE-REQUEST-V1 signature, freshness and replay.
    if (
      serviceId !== "white-hacker" || keyId !== KEY_ID || !/^\d{10}$/.test(timestamp) ||
      !NONCE_PATTERN.test(nonce) || !signature ||
      Math.abs(Date.now() - Number(timestamp) * 1000) > 60_000 ||
      usedNonces.has(nonce)
    ) {
      return reply(401, { error: "Command Centre request rejected." })
    }
    const canonical = canonicalizeShadowcoreRequest({
      serviceId,
      keyId,
      method: "POST",
      originalUrl: path,
      timestamp,
      nonce,
      rawBody: Buffer.from(rawBody, "utf8"),
    })
    let signatureOk = false
    try {
      signatureOk = verify(null, canonical, publicKey, Buffer.from(signature, "base64url"))
    } catch {
      signatureOk = false
    }
    if (!signatureOk) return reply(401, { error: "Command Centre request rejected." })
    usedNonces.add(nonce)

    // HEART: requireHeart('devices:read') verifies the signed owner assertion.
    const assertionToken = headers[OWNER_ASSERTION_HEADER.toLowerCase()]
    const assertion = verifyOwnerSessionAssertion(typeof assertionToken === "string" ? assertionToken : undefined, {
      publicKeyPem,
      expectedKeyId: KEY_ID,
      expectedNonce: nonce,
      requiredScope: "devices:read",
      now: Date.now(),
    })
    if (!assertion || assertion.sessionRef !== SESSION_REF || assertion.keyId !== KEY_ID) {
      return reply(403, { error: "Command Centre request rejected." })
    }

    // Rate limit per authenticated key in a fixed minute window.
    const bucket = isCommands ? counts.commands : counts.status
    const limit = isCommands ? commandLimit : statusLimit
    const now = Date.now()
    if (now >= bucket.reset) {
      bucket.count = 0
      bucket.reset = now + 60_000
    }
    bucket.count += 1
    if (bucket.count > limit) {
      return reply(429, { error: "Rate limited." }, { "retry-after": String(Math.ceil((bucket.reset - now) / 1000)) })
    }

    // Exact field allowlist mirrored from server/commandCentre.ts.
    const allowed = isCommands ? ["accountId", "deviceId", "deviceToken", "command"] : ["accountId", "deviceId", "deviceToken"]
    let body: Record<string, unknown>
    try {
      body = JSON.parse(rawBody) as Record<string, unknown>
    } catch {
      return reply(400, { error: "Command Centre request rejected." })
    }
    const contentType = String(headers["content-type"] ?? "")
    const keys = Object.keys(body)
    if (
      !contentType.toLowerCase().includes("application/json") ||
      keys.some((key) => !allowed.includes(key)) ||
      allowed.some((key) => !keys.includes(key)) ||
      (isCommands && body.command !== "verify-device")
    ) {
      return reply(400, { error: "Command Centre request rejected." })
    }

    // Device credential authentication (authenticateDevice).
    if (body.accountId !== ACCOUNT_ID || body.deviceId !== FX1_DEVICE_ID || body.deviceToken !== acceptedToken) {
      return reply(401, { error: "Command Centre request rejected." })
    }
    // The owner assertion is bound to account and device.
    if (assertion.accountId !== body.accountId || assertion.deviceId !== body.deviceId) {
      return reply(403, { error: "Command Centre request rejected." })
    }
    if (isStatus && !statusPermission) {
      return reply(403, { error: "Command Centre request rejected." })
    }

    requests.push({
      path,
      body,
      keys,
      assertionScopes: assertion.scopes,
      assertionNonce: assertion.requestNonce,
    })

    if (isCommands) {
      const payload = options.commandResponse ? options.commandResponse() : { command: "verify-device", verified: true }
      return reply(200, payload)
    }
    const payload = options.statusResponse ? options.statusResponse() : PR14_STATUS_SNAPSHOT
    return reply(200, payload)
  })

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const address = server.address()
  assert.ok(address && typeof address === "object")
  const origin = `http://127.0.0.1:${address.port}`

  const env: ClientOptions["env"] & Record<string, string | undefined> = {
    NODE_ENV: "development",
    SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV: "true",
    SHADOWCORE_ORIGIN: origin,
    SHADOWCORE_SERVICE_KEY_ID: KEY_ID,
    SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
    FX1_DEVICE_ID,
    FX1_DEVICE_TOKEN: DEVICE_TOKEN,
    FX1_ACCOUNT_ID: ACCOUNT_ID,
    SHADOWCORE_COMMAND_CENTRE_ENABLED: "true",
  }

  return {
    origin,
    env,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  }
}

function freshNonce(): string {
  return randomBytes(32).toString("base64url")
}

function signedHeaders(path: string, rawBody: string, nonce: string, timestampSeconds: number): Record<string, string> {
  const timestamp = String(timestampSeconds)
  const canonical = canonicalizeShadowcoreRequest({
    serviceId: "white-hacker",
    keyId: KEY_ID,
    method: "POST",
    originalUrl: path,
    timestamp,
    nonce,
    rawBody: Buffer.from(rawBody, "utf8"),
  })
  const signature = sign(null, canonical, privateKey).toString("base64url")
  return {
    "content-type": "application/json",
    "x-fx1-service-id": "white-hacker",
    "x-fx1-key-id": KEY_ID,
    "x-fx1-timestamp": timestamp,
    "x-fx1-nonce": nonce,
    "x-fx1-signature": signature,
  }
}

async function rawCommandRequest(
  origin: string,
  input: { path: string; body: Record<string, unknown>; assertionNow?: number; assertionScopes?: Array<"devices:read" | "brain:query"> },
): Promise<Response> {
  const nonce = freshNonce()
  const rawBody = JSON.stringify(input.body)
  const headers = signedHeaders(input.path, rawBody, nonce, Math.floor(Date.now() / 1000))
  const assertion = createOwnerSessionAssertion(
    {
      ...OWNER_SESSION,
      scopes: input.assertionScopes ?? ["devices:read"],
      requestNonce: nonce,
      now: input.assertionNow ?? Date.now(),
    },
    { env: ASSERTION_ENV },
  )
  assert.ok(assertion)
  headers[OWNER_ASSERTION_HEADER] = assertion.token
  return fetch(`${origin}${input.path}`, {
    method: "POST",
    headers: { ...headers, origin } as Record<string, string>,
    body: rawBody,
  })
}

test("PR #14 fixture: status and verify-device succeed with exact request bodies", async () => {
  const fixture = await startFixture()
  try {
    const status = await fetchCommandCentreStatus({ env: fixture.env, ownerSession: OWNER_SESSION })
    assert.equal(status.state, "verified")
    if (status.state === "verified") {
      assert.equal(status.overall, "degraded")
      assert.equal(status.heart, "authorized")
      assert.deepEqual(status.device, { enrolled: true, authorized: true })
      assert.equal(status.verification.deviceCredentialVerification, "verified")
      assert.equal(status.verification.physicalConnectivity, "not_verified")
      assert.ok(status.recent.some((event) => event.action === "heart:devices:read" && event.outcome === "allowed"))
    }

    const command = await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
      { env: fixture.env },
    )
    assert.equal(command.state, "accepted")
    if (command.state === "accepted") {
      assert.equal(command.verified, true)
      assert.equal(command.verification.physicalConnectivity, "not_verified")
    }

    assert.equal(fixture.requests.length, 2)
    assert.deepEqual(fixture.requests[0].keys.sort(), ["accountId", "deviceId", "deviceToken"])
    assert.equal(fixture.requests[0].path, COMMAND_CENTRE_STATUS_PATH)
    assert.deepEqual(fixture.requests[0].assertionScopes, ["devices:read"])
    assert.deepEqual(fixture.requests[1].keys.sort(), ["accountId", "command", "deviceId", "deviceToken"])
    assert.equal(fixture.requests[1].body.command, "verify-device")
    assert.equal(fixture.requests[1].path, COMMAND_CENTRE_COMMANDS_PATH)
    assert.notEqual(fixture.requests[0].assertionNonce, fixture.requests[1].assertionNonce)
  } finally {
    await fixture.close()
  }
})

test("PR #14 fixture rejects the former provisional payload fields with 400", async () => {
  const fixture = await startFixture()
  try {
    // A version/requestId field (former provisional status body) is rejected by SHADOWCORE.
    const legacyStatus = await callShadowcoreCommandCentre(
      "status",
      { version: "FX1-COMMAND-CENTRE-V1", requestId: "00000000-0000-4000-8000-000000000000", accountId: ACCOUNT_ID, deviceId: FX1_DEVICE_ID, deviceToken: DEVICE_TOKEN },
      { env: fixture.env, ownerSession: OWNER_SESSION },
    )
    assert.deepEqual(legacyStatus, { state: "invalid_request", status: 400 })

    // commandId / targetDeviceId (former provisional command body) are rejected too.
    const legacyCommand = await callShadowcoreCommandCentre(
      "commands",
      { version: "FX1-COMMAND-CENTRE-V1", commandId: "00000000-0000-4000-8000-000000000000", command: "verify-device", accountId: ACCOUNT_ID, deviceId: FX1_DEVICE_ID, deviceToken: DEVICE_TOKEN, targetDeviceId: LOCAL_DEVICE_ID },
      { env: fixture.env, ownerSession: OWNER_SESSION },
    )
    assert.deepEqual(legacyCommand, { state: "invalid_request", status: 400 })
    assert.equal(fixture.requests.length, 0)
  } finally {
    await fixture.close()
  }
})

test("PR #14 fixture rejects a replayed nonce with 401", async () => {
  const fixture = await startFixture()
  try {
    const nonce = freshNonce()
    const first = await fetchCommandCentreStatus({ env: fixture.env, ownerSession: OWNER_SESSION, nonceFactory: () => nonce })
    const second = await fetchCommandCentreStatus({ env: fixture.env, ownerSession: OWNER_SESSION, nonceFactory: () => nonce })
    assert.equal(first.state, "verified")
    assert.deepEqual(second, { state: "authentication_failed" })
  } finally {
    await fixture.close()
  }
})

test("PR #14 fixture rejects expired assertions and missing devices:read scope with 403", async () => {
  const fixture = await startFixture()
  try {
    const body = { accountId: ACCOUNT_ID, deviceId: FX1_DEVICE_ID, deviceToken: DEVICE_TOKEN }
    const expired = await rawCommandRequest(fixture.origin, {
      path: COMMAND_CENTRE_STATUS_PATH,
      body,
      assertionNow: Date.now() - 120_000,
    })
    assert.equal(expired.status, 403)

    const wrongScope = await rawCommandRequest(fixture.origin, {
      path: COMMAND_CENTRE_STATUS_PATH,
      body,
      assertionScopes: ["brain:query"],
    })
    assert.equal(wrongScope.status, 403)

    const valid = await rawCommandRequest(fixture.origin, { path: COMMAND_CENTRE_STATUS_PATH, body })
    assert.equal(valid.status, 200)
    const snapshot = await valid.json() as Record<string, unknown>
    assert.equal(snapshot.heart, "authorized")
    // No hardware connectivity claim in the real status response.
    assert.equal(JSON.stringify(snapshot).includes("connected"), false)
  } finally {
    await fixture.close()
  }
})

test("PR #14 fixture enforces service:status:read and device credentials", async () => {
  const noStatus = await startFixture({ statusPermission: false })
  try {
    const status = await fetchCommandCentreStatus({ env: noStatus.env, ownerSession: OWNER_SESSION })
    assert.deepEqual(status, { state: "permission_denied" })
    // Commands only require the devices:read assertion, so verify-device still works.
    const command = await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
      { env: noStatus.env },
    )
    assert.equal(command.state, "accepted")
  } finally {
    await noStatus.close()
  }

  const wrongCredential = await startFixture()
  try {
    const result = await fetchCommandCentreStatus({
      env: { ...wrongCredential.env, FX1_DEVICE_TOKEN: OTHER_DEVICE_TOKEN },
      ownerSession: OWNER_SESSION,
    })
    assert.deepEqual(result, { state: "authentication_failed" })
  } finally {
    await wrongCredential.close()
  }
})

test("PR #14 fixture maps an invalid service signature to authentication_failed", async () => {
  const fixture = await startFixture()
  try {
    const tampering: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers)
      headers.set("x-fx1-signature", randomBytes(64).toString("base64url"))
      return globalThis.fetch(input, { ...init, headers })
    }
    const result = await fetchCommandCentreStatus({
      env: fixture.env,
      ownerSession: OWNER_SESSION,
      fetcher: tampering,
    })
    assert.deepEqual(result, { state: "authentication_failed" })
  } finally {
    await fixture.close()
  }
})

test("PR #14 fixture maps the command rate limit to rate_limited", async () => {
  const fixture = await startFixture({ commandLimitPerMinute: 1 })
  try {
    const first = await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
      { env: fixture.env },
    )
    const second = await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
      { env: fixture.env },
    )
    assert.equal(first.state, "accepted")
    assert.deepEqual(second, { state: "rate_limited" })
  } finally {
    await fixture.close()
  }
})

test("PR #14 fixture mismatched response shapes map to contract_mismatch", async () => {
  const legacy = await startFixture({
    statusResponse: () => ({ version: "FX1-COMMAND-CENTRE-V1", requestId: "x", status: "available", commands: ["verify-device"], checkedAt: "2026-12-26T10:00:00.000Z" }),
    commandResponse: () => ({ version: "FX1-COMMAND-CENTRE-V1", commandId: "x", command: "verify-device", outcome: "verified", verified: true }),
  })
  try {
    assert.deepEqual(
      await fetchCommandCentreStatus({ env: legacy.env, ownerSession: OWNER_SESSION }),
      { state: "contract_mismatch" },
    )
    assert.deepEqual(
      await sendCommandCentreCommand(
        { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
        { env: legacy.env },
      ),
      { state: "contract_mismatch" },
    )
  } finally {
    await legacy.close()
  }

  const notVerified = await startFixture({ commandResponse: () => ({ command: "verify-device", verified: false }) })
  try {
    assert.deepEqual(
      await sendCommandCentreCommand(
        { command: "verify-device", targetDeviceId: LOCAL_DEVICE_ID, ownerSession: OWNER_SESSION },
        { env: notVerified.env },
      ),
      { state: "contract_mismatch" },
    )
  } finally {
    await notVerified.close()
  }
})
