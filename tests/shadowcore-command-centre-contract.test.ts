import test from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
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
 * Contract tests against a fixture server that mirrors the canonical SHADOWCORE
 * PR #14 `server/commandCentre.ts` at
 * 71822210e867a0162bb809c8c42b929818ec1124:
 *  - POST application/json, exact path without query, application/json body
 *  - explicit FX1-COMMAND-CENTRE-V1 envelope: version + requestId (status) or
 *    version + commandId + command + targetDeviceId (commands), UUID validated
 *  - legacy deployment-only envelope (no version) still accepted by SHADOWCORE
 *    for URL-versioned clients: status snapshot / caller-only {command, verified}
 *  - partial V1 envelopes and unknown fields are rejected with 400
 *  - FX1-SERVICE-REQUEST-V1 signature + replay rejection (401)
 *  - X-FX1-Owner-Assertion devices:read (403), JTI replay rejection, 403
 *  - per-key fixed-minute rate limits (429 + Retry-After)
 *  - status requires service:status:read (403)
 *  - target binding resolved from same-account/same-owner/same-key grants and a
 *    non-revoked enrollment; unmatched/ambiguous/revoked targets are rejected
 *    without disclosing registry membership
 *  - audit failure fails closed (503)
 */

const VERSION = "FX1-COMMAND-CENTRE-V1"
const WORKSTATION_ID = "44444444-4444-4444-8444-444444444444"
const OTHER_WORKSTATION_ID = "66666666-6666-4666-8666-666666666666"
const REVOKED_WORKSTATION_ID = "77777777-7777-4777-8777-777777777777"
const TARGET_ENROLLMENT_ID = "88888888-8888-4888-8888-888888888888"
const OTHER_ENROLLMENT_ID = "99999999-9999-4999-8999-999999999999"
const FX1_DEVICE_ID = "55555555-5555-4555-8555-555555555555"
const ACCOUNT_ID = `fx1_${"c".repeat(64)}`
const OTHER_ACCOUNT_ID = `fx1_${"d".repeat(64)}`
const SESSION_REF = "b".repeat(24)
const KEY_ID = "white-hacker-contract"
const DEVICE_TOKEN = "D".repeat(43)
const OTHER_DEVICE_TOKEN = "E".repeat(43)
const OWNER_ID = "env-admin"
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,128}$/
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const UUID_RE = UUID_PATTERN
const TEST_START = Date.now()

const { privateKey, publicKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString()

const OWNER_SESSION = { sessionReference: SESSION_REF, accountId: ACCOUNT_ID, deviceId: FX1_DEVICE_ID }
const ASSERTION_ENV = { SHADOWCORE_SERVICE_KEY_ID: KEY_ID, SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem }

type FixtureRequest = {
  path: string
  body: Record<string, unknown>
  keys: string[]
  deploymentOnly: boolean
  assertionScopes: string[] | null
  assertionNonce: string | null
}

type Grant = {
  keyId: string
  accountId: string
  ownerId: string
  workstationId: string
  deviceId: string
  scopes: string[]
  approvedAt: number
  expiresAt: number
}

type Enrollment = {
  deviceId: string
  accountId: string
  ownerId: string
  scopes: string[]
  tokenHash: string
  revokedAt: Date | null
  retiredAt?: number
  expiresAt: number
}

type FixtureOptions = {
  /** Whether the key holds service:status:read (status route). */
  statusPermission?: boolean
  /** Credential the fixture accepts for the calling deployment deviceId. */
  deviceToken?: string
  statusLimitPerMinute?: number
  commandLimitPerMinute?: number
  statusResponse?: (info: { requestId: string }) => unknown
  commandResponse?: (info: { commandId: string }) => unknown
  /** Simulates an audit log failure (SHADOWCORE answers 503). */
  auditFailure?: boolean
}

const LEGACY_STATUS_SNAPSHOT = {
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

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex")
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_PATTERN.test(value)
}

function withoutKey(record: Record<string, unknown>, key: string): Record<string, unknown> {
  const copy = { ...record }
  delete copy[key]
  return copy
}

async function startFixture(options: FixtureOptions = {}) {
  const requests: FixtureRequest[] = []
  const usedNonces = new Set<string>()
  const usedJtis = new Set<string>()
  const counts = { status: { count: 0, reset: 0 }, commands: { count: 0, reset: 0 } }
  const statusLimit = options.statusLimitPerMinute ?? 30
  const commandLimit = options.commandLimitPerMinute ?? 5
  const acceptedToken = options.deviceToken ?? DEVICE_TOKEN
  const statusPermission = options.statusPermission ?? true
  const expiresAt = TEST_START + 3_600_000

  const enrollments = new Map<string, Enrollment>([
    [FX1_DEVICE_ID, {
      deviceId: FX1_DEVICE_ID,
      accountId: ACCOUNT_ID,
      ownerId: OWNER_ID,
      scopes: ["devices:read"],
      tokenHash: sha256(acceptedToken),
      revokedAt: null,
      expiresAt,
    }],
    [TARGET_ENROLLMENT_ID, {
      deviceId: TARGET_ENROLLMENT_ID,
      accountId: ACCOUNT_ID,
      ownerId: OWNER_ID,
      scopes: ["devices:read", "brain:query"],
      tokenHash: sha256("target-enrollment-token-unused-by-caller"),
      revokedAt: null,
      expiresAt,
    }],
    [OTHER_ENROLLMENT_ID, {
      deviceId: OTHER_ENROLLMENT_ID,
      accountId: OTHER_ACCOUNT_ID,
      ownerId: OWNER_ID,
      scopes: ["devices:read"],
      tokenHash: sha256("other-account-enrollment-token"),
      revokedAt: null,
      expiresAt,
    }],
  ])

  const grants: Grant[] = [
    {
      keyId: KEY_ID,
      accountId: ACCOUNT_ID,
      ownerId: OWNER_ID,
      workstationId: WORKSTATION_ID,
      deviceId: TARGET_ENROLLMENT_ID,
      scopes: ["devices:read"],
      approvedAt: TEST_START - 60_000,
      expiresAt,
    },
    // A grant for the same key and owner but a DIFFERENT account. Sending it
    // under ACCOUNT_ID must not resolve.
    {
      keyId: KEY_ID,
      accountId: OTHER_ACCOUNT_ID,
      ownerId: OWNER_ID,
      workstationId: OTHER_WORKSTATION_ID,
      deviceId: OTHER_ENROLLMENT_ID,
      scopes: ["devices:read"],
      approvedAt: TEST_START - 60_000,
      expiresAt,
    },
  ]

  const revokedWorkstations = new Set<string>()

  function resolveTarget(keyId: string, accountId: string, workstationId: string): string | undefined {
    const now = Date.now()
    const ids = new Set(grants.filter((grant) =>
      grant.keyId === keyId &&
      grant.accountId === accountId &&
      grant.ownerId === OWNER_ID &&
      grant.workstationId === workstationId &&
      grant.approvedAt <= now &&
      grant.expiresAt > now &&
      grant.scopes.includes("devices:read") &&
      !revokedWorkstations.has(grant.workstationId),
    ).map((grant) => grant.deviceId))
    const matches = [...enrollments.values()].filter((device) =>
      ids.has(device.deviceId) &&
      device.accountId === accountId &&
      device.ownerId === OWNER_ID &&
      device.retiredAt === undefined &&
      device.expiresAt > now &&
      device.scopes.includes("devices:read"),
    )
    // One unambiguous active enrollment is required.
    return matches.length === 1 ? matches[0].deviceId : undefined
  }

  function authenticateCaller(accountId: unknown, deviceId: unknown, token: unknown): boolean {
    if (typeof deviceId !== "string" || typeof token !== "string") return false
    const enrollment = enrollments.get(deviceId)
    if (!enrollment) return false
    if (accountId !== enrollment.accountId) return false
    if (enrollment.ownerId !== OWNER_ID) return false
    if (enrollment.retiredAt !== undefined || enrollment.expiresAt <= Date.now()) return false
    if (enrollment.revokedAt !== null) return false
    return enrollment.tokenHash === sha256(token)
  }

  const server = createServer(async (request: IncomingMessage, response: ServerResponse) => {
    const reply = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      response.writeHead(status, { "content-type": "application/json", ...headers })
      response.end(JSON.stringify(body))
    }
    const originalUrl = request.url ?? ""
    const path = originalUrl.split("?")[0]
    const isStatus = path === COMMAND_CENTRE_STATUS_PATH
    const isCommands = path === COMMAND_CENTRE_COMMANDS_PATH
    if (!isStatus && !isCommands) return reply(404, { error: "Command Centre request rejected." })
    const hasQuery = originalUrl !== path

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

    // Guard: rate limit per authenticated key and route (fixed 60 s window).
    // Runs before owner assertion verification, so malformed assertions count.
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
    // Reused assertion JTI is rejected.
    if (usedJtis.has(assertion.jti)) return reply(403, { error: "Command Centre request rejected." })
    usedJtis.add(assertion.jti)

    const contentType = String(headers["content-type"] ?? "")
    if (hasQuery || !contentType.toLowerCase().includes("application/json")) {
      return reply(400, { error: "Command Centre request rejected." })
    }
    let body: Record<string, unknown>
    try {
      const parsed: unknown = JSON.parse(rawBody)
      if (!isPlainObject(parsed)) return reply(400, { error: "Command Centre request rejected." })
      body = parsed
    } catch {
      return reply(400, { error: "Command Centre request rejected." })
    }

    // Canonical envelope validation: a partial V1 envelope is rejected; a body
    // without `version` uses the legacy deployment-only schema.
    const deploymentOnly = !Object.hasOwn(body, "version")
    const schema = deploymentOnly
      ? ["accountId", "deviceId", "deviceToken", ...(isCommands ? ["command"] : [])]
      : [
          "version",
          "accountId",
          "deviceId",
          "deviceToken",
          ...(isCommands ? ["commandId", "command", "targetDeviceId"] : ["requestId"]),
        ]
    const keys = Object.keys(body)
    const validEnvelope =
      keys.length === schema.length &&
      schema.every((key) => Object.hasOwn(body, key)) &&
      (!isCommands || body.command === "verify-device") &&
      (deploymentOnly || (
        body.version === VERSION &&
        (isCommands
          ? isUuid(body.commandId) && isUuid(body.targetDeviceId)
          : isUuid(body.requestId))
      ))
    if (!validEnvelope) return reply(400, { error: "Command Centre request rejected." })

    // authorize(): owner recheck binds assertion to the account/device in body.
    if (assertion.accountId !== body.accountId || assertion.deviceId !== body.deviceId) {
      return reply(403, { error: "Command Centre request rejected." })
    }
    if (isStatus && !statusPermission) {
      return reply(403, { error: "Command Centre request rejected." })
    }

    // authenticateDevice(): the calling deployment credential.
    if (!authenticateCaller(body.accountId, body.deviceId, body.deviceToken)) {
      return reply(401, { error: "Command Centre request rejected." })
    }

    requests.push({
      path,
      body,
      keys,
      deploymentOnly,
      assertionScopes: assertion.scopes,
      assertionNonce: assertion.requestNonce,
    })

    // Audit failure fails closed before returning success.
    const respondOk = (payload: unknown) => {
      if (options.auditFailure) return reply(503, { error: "Command Centre request rejected." })
      return reply(200, payload)
    }

    if (isCommands) {
      if (deploymentOnly) {
        // Legacy deployment-only: confirms only the caller, never a target.
        return respondOk({ command: "verify-device", verified: true })
      }
      const accountId = String(body.accountId)
      const targetDeviceId = String(body.targetDeviceId)
      const commandId = String(body.commandId)
      const resolved = resolveTarget(keyId, accountId, targetDeviceId)
      // Re-resolve after a fresh credential/revocation read, as SHADOWCORE does.
      const targetEnrollment = resolved ? enrollments.get(resolved) : undefined
      const active = Boolean(resolved && targetEnrollment && targetEnrollment.revokedAt === null &&
        authenticateCaller(body.accountId, body.deviceId, body.deviceToken))
      const verified = active && resolved === resolveTarget(keyId, accountId, targetDeviceId)
      const reason = verified ? "Workstation matches the active owner grant." : "Target not authorized."
      if (options.commandResponse) {
        return respondOk(options.commandResponse({ commandId }))
      }
      return respondOk({
        version: VERSION,
        commandId,
        command: "verify-device",
        verified,
        outcome: verified ? "verified" : "rejected",
        reason,
        checkedAt: new Date().toISOString(),
      })
    }

    if (deploymentOnly) {
      // Legacy deployment-only status snapshot (not the V1 envelope).
      return respondOk(LEGACY_STATUS_SNAPSHOT)
    }
    const requestId = String(body.requestId)
    if (options.statusResponse) return respondOk(options.statusResponse({ requestId }))
    return respondOk({
      version: VERSION,
      requestId,
      status: "degraded",
      commands: ["verify-device"],
      checkedAt: new Date().toISOString(),
    })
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
    grants,
    enrollments,
    revokeWorkstation: (workstationId: string) => { revokedWorkstations.add(workstationId) },
    restoreWorkstation: (workstationId: string) => { revokedWorkstations.delete(workstationId) },
    revokeEnrollment: (deviceId: string) => {
      const enrollment = enrollments.get(deviceId)
      if (enrollment) enrollment.revokedAt = new Date()
    },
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
  input: {
    path: string
    body: unknown
    assertionNow?: number
    assertionScopes?: Array<"devices:read" | "brain:query">
    assertionJti?: string
    assertionOverride?: string
    sessionReference?: string
  },
): Promise<Response> {
  const nonce = freshNonce()
  const rawBody = JSON.stringify(input.body)
  const headers = signedHeaders(input.path, rawBody, nonce, Math.floor(Date.now() / 1000))
  if (input.assertionOverride !== undefined) {
    headers[OWNER_ASSERTION_HEADER] = input.assertionOverride
  } else {
    const assertion = createOwnerSessionAssertion(
      {
        ...OWNER_SESSION,
        sessionReference: input.sessionReference ?? OWNER_SESSION.sessionReference,
        scopes: input.assertionScopes ?? ["devices:read"],
        requestNonce: nonce,
        now: input.assertionNow ?? Date.now(),
        jti: input.assertionJti,
      },
      { env: ASSERTION_ENV },
    )
    assert.ok(assertion)
    headers[OWNER_ASSERTION_HEADER] = assertion.token
  }
  return fetch(`${origin}${input.path}`, {
    method: "POST",
    headers: { ...headers, origin } as Record<string, string>,
    body: rawBody,
  })
}

test("canonical explicit V1 fixture: status and verify-device transmit targetDeviceId and validate echoes", async () => {
  const fixture = await startFixture()
  try {
    const status = await fetchCommandCentreStatus({ env: fixture.env, ownerSession: OWNER_SESSION })
    assert.equal(status.state, "verified")
    if (status.state === "verified") {
      assert.equal(status.version, VERSION)
      assert.match(status.requestId, UUID_RE)
      assert.equal(status.status, "degraded")
      assert.deepEqual(status.commands, ["verify-device"])
      assert.equal(new Date(status.checkedAt).toISOString(), status.checkedAt)
      assert.equal(status.verification.deploymentCredentialVerification, "verified")
      assert.equal(status.verification.physicalConnectivity, "not_verified")
      assert.equal("targetDeviceVerification" in status.verification, false)
    }

    const command = await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: WORKSTATION_ID, ownerSession: OWNER_SESSION },
      { env: fixture.env },
    )
    assert.equal(command.state, "accepted")
    if (command.state === "accepted") {
      assert.equal(command.version, VERSION)
      assert.equal(command.command, "verify-device")
      assert.equal(command.outcome, "verified")
      assert.equal(command.verified, true)
      assert.equal(command.verification.shadowcoreHeartAuthorization, "authorized")
      assert.equal(command.verification.deploymentCredentialVerification, "verified")
      assert.equal(command.verification.targetDeviceVerification, "verified")
      assert.equal(command.verification.physicalConnectivity, "not_verified")
    }

    assert.equal(fixture.requests.length, 2)
    const [statusRequest, commandRequest] = fixture.requests
    assert.equal(statusRequest.path, COMMAND_CENTRE_STATUS_PATH)
    assert.equal(statusRequest.deploymentOnly, false)
    assert.deepEqual(statusRequest.keys.sort(), ["accountId", "deviceId", "deviceToken", "requestId", "version"])
    assert.equal(statusRequest.body.version, VERSION)
    assert.match(String(statusRequest.body.requestId), UUID_RE)
    assert.equal(statusRequest.body.deviceId, FX1_DEVICE_ID)
    assert.deepEqual(statusRequest.assertionScopes, ["devices:read"])

    assert.equal(commandRequest.path, COMMAND_CENTRE_COMMANDS_PATH)
    assert.equal(commandRequest.deploymentOnly, false)
    assert.deepEqual(
      commandRequest.keys.sort(),
      ["accountId", "command", "commandId", "deviceId", "deviceToken", "targetDeviceId", "version"],
    )
    assert.equal(commandRequest.body.version, VERSION)
    assert.match(String(commandRequest.body.commandId), UUID_RE)
    assert.equal(commandRequest.body.command, "verify-device")
    assert.equal(commandRequest.body.deviceId, FX1_DEVICE_ID)
    assert.equal(commandRequest.body.targetDeviceId, WORKSTATION_ID)
    assert.notEqual(commandRequest.body.targetDeviceId, commandRequest.body.deviceId)
    assert.equal(commandRequest.body.commandId, command.state === "accepted" ? command.commandId : null)
    assert.notEqual(statusRequest.assertionNonce, commandRequest.assertionNonce)
    // Each explicit V1 request has its own ID; neither is reused across routes.
    assert.notEqual(statusRequest.body.requestId, commandRequest.body.commandId)
  } finally {
    await fixture.close()
  }
})

test("canonical fixture: partial V1 envelopes fail 400 while the legacy deployment-only path is caller-only", async () => {
  const fixture = await startFixture({ statusLimitPerMinute: 100, commandLimitPerMinute: 100 })
  try {
    const base = { accountId: ACCOUNT_ID, deviceId: FX1_DEVICE_ID, deviceToken: DEVICE_TOKEN }
    const completeStatus = { ...base, version: VERSION, requestId: "00000000-0000-4000-8000-000000000000" }
    const completeCommand = {
      ...base,
      version: VERSION,
      commandId: "11111111-1111-4111-8111-111111111111",
      command: "verify-device",
      targetDeviceId: WORKSTATION_ID,
    }

    // Control: a complete V1 status envelope succeeds.
    const control = await rawCommandRequest(fixture.origin, { path: COMMAND_CENTRE_STATUS_PATH, body: completeStatus })
    assert.equal(control.status, 200)
    const controlBody = await control.json() as Record<string, unknown>
    assert.equal(controlBody.version, VERSION)
    assert.equal(controlBody.requestId, completeStatus.requestId)
    assert.equal(controlBody.status, "degraded")
    assert.deepEqual(controlBody.commands, ["verify-device"])

    // Legacy envelope (no version field) is still accepted by SHADOWCORE but
    // returns the legacy snapshot and never a V1 response.
    const legacyStatus = await rawCommandRequest(fixture.origin, { path: COMMAND_CENTRE_STATUS_PATH, body: base })
    assert.equal(legacyStatus.status, 200)
    const legacySnapshot = await legacyStatus.json() as Record<string, unknown>
    assert.equal(legacySnapshot.overall, "degraded")
    assert.equal("version" in legacySnapshot, false)
    assert.equal("requestId" in legacySnapshot, false)

    // Legacy command confirms only the caller: no target is sent or checked.
    const legacyCommand = await rawCommandRequest(fixture.origin, {
      path: COMMAND_CENTRE_COMMANDS_PATH,
      body: { ...base, command: "verify-device" },
    })
    assert.equal(legacyCommand.status, 200)
    assert.deepEqual(await legacyCommand.json(), { command: "verify-device", verified: true })

    // Partial V1 envelopes are rejected with 400.
    const statusWithoutRequestId = withoutKey(completeStatus, "requestId")
    const statusWithoutVersion = withoutKey(completeStatus, "version")
    const partialStatusCases: object[] = [
      { ...base, version: VERSION },
      statusWithoutRequestId,
      { ...statusWithoutVersion, extra: true },
      { ...completeStatus, requestId: "not-a-uuid" },
      { ...completeStatus, requestId: "00000000-0000-0000-8000-000000000000" },
      { ...completeStatus, version: "FX1-COMMAND-CENTRE-V2" },
      { ...completeStatus, extra: true },
    ]
    for (const payload of partialStatusCases) {
      const response = await rawCommandRequest(fixture.origin, { path: COMMAND_CENTRE_STATUS_PATH, body: payload })
      assert.equal(response.status, 400, JSON.stringify(payload))
    }

    const commandWithoutCommandId = withoutKey(completeCommand, "commandId")
    const commandWithoutTarget = withoutKey(completeCommand, "targetDeviceId")
    const partialCommandCases: object[] = [
      { ...base, version: VERSION, command: "verify-device" },
      commandWithoutCommandId,
      commandWithoutTarget,
      { ...completeCommand, commandId: "not-a-uuid" },
      { ...completeCommand, targetDeviceId: "pc" },
      { ...completeCommand, targetDeviceId: "44444444-4444-4444-0444-444444444444" },
      { ...completeCommand, command: "shell" },
      { ...completeCommand, version: "FX1-COMMAND-CENTRE-V2" },
      { ...completeCommand, extra: true },
    ]
    for (const payload of partialCommandCases) {
      const response = await rawCommandRequest(fixture.origin, { path: COMMAND_CENTRE_COMMANDS_PATH, body: payload })
      assert.equal(response.status, 400, JSON.stringify(payload))
    }
  } finally {
    await fixture.close()
  }
})

test("canonical fixture: SHADOWCORE HEART independently verifies the target binding", async () => {
  const fixture = await startFixture({ commandLimitPerMinute: 100 })
  try {
    const send = (targetDeviceId: string) => sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId, ownerSession: OWNER_SESSION },
      { env: fixture.env },
    )

    // Bound workstation → verified.
    const accepted = await send(WORKSTATION_ID)
    assert.equal(accepted.state, "accepted")
    if (accepted.state === "accepted") assert.equal(accepted.verified, true)

    // No grant for this workstation → rejected (indistinguishable from inactive).
    const ungranted = await send(REVOKED_WORKSTATION_ID)
    assert.equal(ungranted.state, "target_rejected")
    if (ungranted.state === "target_rejected") {
      assert.equal(ungranted.outcome, "rejected")
      assert.equal(ungranted.verified, false)
      assert.equal(ungranted.reason, "Target not authorized.")
    }

    // A grant exists for this workstation only under ANOTHER account. Sent under
    // the caller's account, it must not resolve (cross-account rejected).
    const crossAccount = await send(OTHER_WORKSTATION_ID)
    assert.equal(crossAccount.state, "target_rejected")
    if (crossAccount.state === "target_rejected") assert.equal(crossAccount.verified, false)

    // A revoked grant denies the target.
    fixture.revokeWorkstation(WORKSTATION_ID)
    const revokedGrant = await send(WORKSTATION_ID)
    assert.equal(revokedGrant.state, "target_rejected")
    if (revokedGrant.state === "target_rejected") assert.equal(revokedGrant.verified, false)
    fixture.restoreWorkstation(WORKSTATION_ID)

    // A non-revoked grant pointing at a revoked enrollment denies the target.
    fixture.revokeEnrollment(TARGET_ENROLLMENT_ID)
    const revokedEnrollment = await send(WORKSTATION_ID)
    assert.equal(revokedEnrollment.state, "target_rejected")
    if (revokedEnrollment.state === "target_rejected") assert.equal(revokedEnrollment.verified, false)

    // Every command sent the explicit V1 envelope with the selected target.
    assert.ok(fixture.requests.length >= 5)
    for (const request of fixture.requests) {
      assert.equal(request.deploymentOnly, false)
      assert.equal(request.body.version, VERSION)
      assert.deepEqual(
        Object.keys(request.body).sort(),
        ["accountId", "command", "commandId", "deviceId", "deviceToken", "targetDeviceId", "version"],
      )
    }
  } finally {
    await fixture.close()
  }
})

test("canonical fixture rejects a replayed nonce with 401", async () => {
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

test("canonical fixture rejects expired, malformed, replayed and wrong-scope assertions with 403", async () => {
  const fixture = await startFixture({ statusLimitPerMinute: 100 })
  try {
    const body = {
      version: VERSION,
      requestId: "00000000-0000-4000-8000-000000000000",
      accountId: ACCOUNT_ID,
      deviceId: FX1_DEVICE_ID,
      deviceToken: DEVICE_TOKEN,
    }

    // Expired assertion.
    const expired = await rawCommandRequest(fixture.origin, {
      path: COMMAND_CENTRE_STATUS_PATH,
      body,
      assertionNow: Date.now() - 120_000,
    })
    assert.equal(expired.status, 403)

    // Wrong scope.
    const wrongScope = await rawCommandRequest(fixture.origin, {
      path: COMMAND_CENTRE_STATUS_PATH,
      body,
      assertionScopes: ["brain:query"],
    })
    assert.equal(wrongScope.status, 403)

    // Malformed (non-parseable) assertion token.
    const malformed = await rawCommandRequest(fixture.origin, {
      path: COMMAND_CENTRE_STATUS_PATH,
      body,
      assertionOverride: "not-an-assertion",
    })
    assert.equal(malformed.status, 403)

    // Replayed assertion JTI (a fresh nonce and signature do not rescue it).
    const jti = randomBytes(16).toString("base64url")
    const firstAssertion = await rawCommandRequest(fixture.origin, {
      path: COMMAND_CENTRE_STATUS_PATH,
      body,
      assertionJti: jti,
    })
    assert.equal(firstAssertion.status, 200)
    const replayedJti = await rawCommandRequest(fixture.origin, {
      path: COMMAND_CENTRE_STATUS_PATH,
      body,
      assertionJti: jti,
    })
    assert.equal(replayedJti.status, 403)

    // Valid assertion still succeeds afterwards.
    const valid = await rawCommandRequest(fixture.origin, { path: COMMAND_CENTRE_STATUS_PATH, body })
    assert.equal(valid.status, 200)
    const snapshot = await valid.json() as Record<string, unknown>
    assert.equal(snapshot.version, VERSION)
    assert.match(String(snapshot.requestId), UUID_RE)
    assert.equal(snapshot.status, "degraded")
    assert.deepEqual(snapshot.commands, ["verify-device"])
    // No hardware connectivity claim in the real status response.
    assert.equal(JSON.stringify(snapshot).includes("connected"), false)
  } finally {
    await fixture.close()
  }
})

test("canonical fixture enforces service:status:read, device credentials and audit fail-closed", async () => {
  const noStatus = await startFixture({ statusPermission: false })
  try {
    const status = await fetchCommandCentreStatus({ env: noStatus.env, ownerSession: OWNER_SESSION })
    assert.deepEqual(status, { state: "permission_denied" })
    // Commands only require the devices:read assertion, so verify-device still works.
    const command = await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: WORKSTATION_ID, ownerSession: OWNER_SESSION },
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

  const auditFailure = await startFixture({ auditFailure: true })
  try {
    assert.deepEqual(
      await fetchCommandCentreStatus({ env: auditFailure.env, ownerSession: OWNER_SESSION }),
      { state: "service_unavailable", reason: "http_503" },
    )
    assert.deepEqual(
      await sendCommandCentreCommand(
        { command: "verify-device", targetDeviceId: WORKSTATION_ID, ownerSession: OWNER_SESSION },
        { env: auditFailure.env },
      ),
      { state: "service_unavailable", reason: "http_503" },
    )
  } finally {
    await auditFailure.close()
  }
})

test("canonical fixture maps an invalid service signature to authentication_failed", async () => {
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

test("canonical fixture maps the command rate limit to rate_limited", async () => {
  const fixture = await startFixture({ commandLimitPerMinute: 1 })
  try {
    const first = await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: WORKSTATION_ID, ownerSession: OWNER_SESSION },
      { env: fixture.env },
    )
    const second = await sendCommandCentreCommand(
      { command: "verify-device", targetDeviceId: WORKSTATION_ID, ownerSession: OWNER_SESSION },
      { env: fixture.env },
    )
    assert.equal(first.state, "accepted")
    assert.deepEqual(second, { state: "rate_limited" })
  } finally {
    await fixture.close()
  }
})

test("canonical fixture: legacy or mismatched V1 response shapes map to contract_mismatch", async () => {
  const statusOverrides: Array<(info: { requestId: string }) => unknown> = [
    // Legacy snapshot returned for an explicit V1 request.
    () => LEGACY_STATUS_SNAPSHOT,
    // Echo mismatch.
    () => ({ version: VERSION, requestId: "00000000-0000-4000-8000-000000000000", status: "degraded", commands: ["verify-device"], checkedAt: "2026-12-26T10:00:00.000Z" }),
    // Extra field / wrong command list.
    ({ requestId }) => ({ version: VERSION, requestId, status: "degraded", commands: ["verify-device"], checkedAt: "2026-12-26T10:00:00.000Z", extra: true }),
    ({ requestId }) => ({ version: VERSION, requestId, status: "unavailable", commands: ["verify-device"], checkedAt: "2026-12-26T10:00:00.000Z" }),
  ]
  for (const [index, statusResponse] of statusOverrides.entries()) {
    const fixture = await startFixture({ statusResponse })
    try {
      assert.deepEqual(
        await fetchCommandCentreStatus({ env: fixture.env, ownerSession: OWNER_SESSION }),
        { state: "contract_mismatch" },
        `status override ${index}`,
      )
    } finally {
      await fixture.close()
    }
  }

  const commandOverrides: Array<(info: { commandId: string }) => unknown> = [
    // Legacy deployment-only shape returned for an explicit V1 request.
    () => ({ command: "verify-device", verified: true }),
    // Echo mismatch.
    () => ({ version: VERSION, commandId: "00000000-0000-4000-8000-000000000000", command: "verify-device", verified: true, outcome: "verified", reason: "Workstation matches the active owner grant.", checkedAt: "2026-12-26T10:05:00.000Z" }),
    // verified/outcome disagreement.
    ({ commandId }) => ({ version: VERSION, commandId, command: "verify-device", verified: true, outcome: "rejected", reason: "Target not authorized.", checkedAt: "2026-12-26T10:05:00.000Z" }),
    ({ commandId }) => ({ version: VERSION, commandId, command: "verify-device", verified: false, outcome: "verified", reason: "Target not authorized.", checkedAt: "2026-12-26T10:05:00.000Z" }),
    // Extra field.
    ({ commandId }) => ({ version: VERSION, commandId, command: "verify-device", verified: true, outcome: "verified", reason: "Workstation matches the active owner grant.", checkedAt: "2026-12-26T10:05:00.000Z", extra: true }),
  ]
  for (const [index, commandResponse] of commandOverrides.entries()) {
    const fixture = await startFixture({ commandResponse })
    try {
      assert.deepEqual(
        await sendCommandCentreCommand(
          { command: "verify-device", targetDeviceId: WORKSTATION_ID, ownerSession: OWNER_SESSION },
          { env: fixture.env },
        ),
        { state: "contract_mismatch" },
        `command override ${index}`,
      )
    } finally {
      await fixture.close()
    }
  }
})

test("canonical fixture: WHITE HACKER never sends the legacy deployment-only envelope", async () => {
  const fixture = await startFixture()
  try {
    await callShadowcoreCommandCentre(
      "status",
      { accountId: ACCOUNT_ID, deviceId: FX1_DEVICE_ID, deviceToken: DEVICE_TOKEN },
      { env: fixture.env, ownerSession: OWNER_SESSION },
    )
    // A legacy body is accepted by SHADOWCORE as deployment-only: recorded for contrast.
    assert.equal(fixture.requests.length, 1)
    assert.equal(fixture.requests[0].deploymentOnly, true)

    // The adapter itself always sends explicit V1 (tested again here from a clean state).
    const adaptedStatus = await fetchCommandCentreStatus({ env: fixture.env, ownerSession: OWNER_SESSION })
    assert.equal(adaptedStatus.state, "verified")
    assert.equal(fixture.requests.length, 2)
    assert.equal(fixture.requests[1].deploymentOnly, false)
    assert.equal(fixture.requests[1].body.version, VERSION)
    assert.match(String(fixture.requests[1].body.requestId), UUID_RE)
  } finally {
    await fixture.close()
  }
})
