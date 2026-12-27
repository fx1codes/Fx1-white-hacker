import test from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto"
import { createRequire } from "node:module"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { pathToFileURL } from "node:url"
import { callShadowcoreLearning } from "../lib/shadowcore-client.ts"
import { OWNER_SESSION_ASSERTION_VERSION, OWNER_SESSION_SCOPES } from "../lib/owner-session-assertion.ts"

/**
 * Cross-repository contract test against the real SHADOWCORE PR #15
 * `learning:delete` contract (Fx1cryptos/shadow-core PR #15). Opt-in, like the
 * existing PR #14 contract test:
 *
 *   SHADOWCORE_PR15_CHECKOUT=/path/to/shadow-core@pr15 npm test
 *
 * The checkout must contain `server.ts` with `requireHeart('learning:delete')`
 * on the delete route and have its dependencies installed. Skipped (not
 * failed) when the checkout is absent.
 */

const checkout = process.env.SHADOWCORE_PR15_CHECKOUT?.trim()
const serverSource = checkout && fs.existsSync(path.join(checkout, "server.ts"))
  ? fs.readFileSync(path.join(checkout, "server.ts"), "utf8")
  : ""
const checkoutReady = Boolean(checkout && serverSource.includes("requireHeart('learning:delete')"))
const skip = checkoutReady
  ? false
  : "set SHADOWCORE_PR15_CHECKOUT to a SHADOWCORE PR #15 checkout with dependencies installed"

type ContractServer = {
  close(callback: () => void): void
  once(event: string, callback: () => void): void
  address(): { port: number }
}
type ContractRequest = {
  rawBody?: Buffer
  headers: Record<string, string | string[] | undefined>
  body?: Record<string, unknown>
  params: Record<string, string>
}
type ContractResponse = {
  status(code: number): ContractResponse
  json(body: unknown): ContractResponse
  sendStatus?(code: number): ContractResponse
}
type ContractExpressApp = {
  use(handler: unknown): void
  post(route: string, ...handlers: unknown[]): void
  listen(port: number, host: string): ContractServer
}
type ContractExpressFactory = {
  (): ContractExpressApp
  json(options?: { verify?: (request: ContractRequest, response: unknown, body: Buffer) => void }): unknown
}
type ContractTransactionClient = { query(sql: string, values: unknown[]): Promise<unknown> }
type ContractTransaction = (id: string, operation: (client: ContractTransactionClient) => Promise<unknown>) => Promise<unknown>

const KEY_ID_DEFAULT = "white-hacker-pr15-default"
const KEY_ID_DELETE = "white-hacker-pr15-delete"
const KEY_ID_REVIEW = "white-hacker-pr15-review"
const ORIGIN_APPROVALS = "/api/settings/service-integrations/white-hacker"

test("WHITE HACKER's learning:delete request satisfies the real SHADOWCORE PR #15 HEART contract", { skip }, async (t) => {
  const root = checkout as string
  const saved: Record<string, string | undefined> = {}
  const names = ["FX1_DATA_DIR", "FX1_HEART_ACCOUNT_OWNERS", "FX1_ADMIN_PASSCODE", "FX1_SESSION_SECRET", "NODE_ENV"]
  for (const name of names) saved[name] = process.env[name]

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fx1-pr15-delete-contract-"))
  process.env.FX1_DATA_DIR = dataDir
  process.env.FX1_ADMIN_PASSCODE = randomBytes(16).toString("hex")
  process.env.FX1_SESSION_SECRET = randomBytes(32).toString("hex")
  Reflect.set(process.env, "NODE_ENV", "test")

  const accountId = `fx1_${"a".repeat(64)}`
  process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [accountId]: "env-admin" })

  const requireFromCheckout = createRequire(path.join(root, "package.json"))
  const express = requireFromCheckout("express") as ContractExpressFactory
  const moduleAt = (relative: string) => import(pathToFileURL(path.join(root, "server", relative)).href)

  let server: ContractServer | undefined
  try {
    const { registerOwnerApprovals } = await moduleAt("ownerApproval.ts") as {
      registerOwnerApprovals: (app: ContractExpressApp, track: unknown, transaction: ContractTransaction) => void
    }
    const { createApplicationWork } = await moduleAt("applicationWork.ts") as {
      createApplicationWork: () => { track: unknown }
    }
    const { signSessionToken } = await moduleAt("security.ts") as {
      signSessionToken: (user: { id: string; username: string; role: string; createdAt: string }) => { token: string }
    }
    const { requireHeart, activeKey } = await moduleAt("ownerHeart.ts") as {
      requireHeart: (permission: string) => (req: ContractRequest, res: ContractResponse, next: () => void) => void
      activeKey: (keyId: string, accountId: string, permission: string) => unknown
    }
    const { revokeWhiteHackerKey } = await moduleAt("serviceAuth.ts") as {
      revokeWhiteHackerKey: (keyId: string, actor: unknown) => boolean
    }
    const { loadState } = await moduleAt("store.ts") as {
      loadState: () => {
        serviceIntegrations: Array<{ permissions: string[]; keys: Array<{ id: string; permissions: string[] }> }>
      }
    }
    const ownerPolicy = await moduleAt("ownerPolicy.ts") as {
      VERSION: string
      scopes: readonly string[]
      validScopes: (value: unknown) => boolean
    }

    const actor = { id: "env-admin", username: "admin", role: "admin", createdAt: new Date().toISOString() }
    const bearer = "Bearer " + signSessionToken(actor).token

    const app = express()
    app.use(express.json({ verify(request, _response, buffer) { request.rawBody = buffer } }))
    const devices = new Map<string, { hash: unknown; last_seen_at: Date | null; revoked_at: Date | null }>()
    const transaction: ContractTransaction = async (id, operation) => {
      assert.equal(id, accountId)
      return operation({
        query: async (sql: string, values: unknown[]) => {
          if (/fx1_devices/.test(sql)) {
            assert.equal(values[0], accountId)
            const deviceKey = String(values[1])
            const row = devices.get(deviceKey)
            if (sql.includes("INSERT INTO")) {
              assert.ok(!row)
              devices.set(deviceKey, { hash: values[2], last_seen_at: null, revoked_at: null })
            } else if (sql.includes("SELECT")) {
              return { rows: row ? [row] : [] }
            } else {
              if (!row || row.revoked_at) return { rowCount: 0 }
              if (sql.includes("SET revoked_at")) row.revoked_at = new Date()
              else if (row.hash === values[2]) row.last_seen_at = new Date()
              else return { rowCount: 0 }
              return { rowCount: 1 }
            }
          }
          return { rows: [] }
        },
      })
    }

    const { track } = createApplicationWork()
    registerOwnerApprovals(app, track, transaction)
    // Mirrors the PR #15 route registration in server.ts: the delete handler is
    // reachable only through requireHeart('learning:delete').
    app.post(
      "/api/integrations/white-hacker/v1/learning/records/:recordId/delete",
      requireHeart("learning:delete"),
      (request: ContractRequest, response: ContractResponse) => {
        assert.ok(request.rawBody && request.rawBody.byteLength > 0, "the signed raw body is available to the service auth middleware")
        response.json({ deleted: true })
      },
    )

    const startedServer = app.listen(0, "127.0.0.1")
    server = startedServer
    await new Promise<void>((resolve) => startedServer.once("listening", resolve))
    const origin = `http://127.0.0.1:${startedServer.address().port}`

    const admin = (route: string, body: object) =>
      fetch(`${origin}${ORIGIN_APPROVALS}/${route}`, {
        method: "POST",
        headers: { authorization: bearer, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      })

    const expiresAt = new Date(Date.now() + 3_600_000).toISOString()
    const pairDefault = generateKeyPairSync("ed25519")
    const pairDelete = generateKeyPairSync("ed25519")
    const pairReview = generateKeyPairSync("ed25519")
    const pemOf = (pair: typeof pairDefault) => ({
      publicKeyPem: pair.publicKey.export({ format: "pem", type: "spki" }).toString(),
      privateKeyPem: pair.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
    })

    // 1. A default (unscoped) key never receives learning:delete.
    const defaultKey = await admin("keys", {
      keyId: KEY_ID_DEFAULT,
      publicKeyPem: pemOf(pairDefault).publicKeyPem,
      expiresAt,
    })
    assert.equal(defaultKey.status, 201)
    const defaultBody = await defaultKey.json() as { service: { permissions: string[] } }
    assert.equal(defaultBody.service.permissions.includes("learning:delete"), false)

    // 2. Only an account-scoped request that explicitly lists learning:delete grants it.
    const deleteScopes = ["brain:query", "learning:read", "learning:review", "learning:delete", "devices:read"]
    const deletePermissions = ["service:verify", "service:status:read", ...deleteScopes]
    const deleteKey = await admin("keys", {
      keyId: KEY_ID_DELETE,
      accountId,
      permissions: deletePermissions,
      publicKeyPem: pemOf(pairDelete).publicKeyPem,
      expiresAt,
    })
    assert.equal(deleteKey.status, 201, await deleteKey.clone().text())
    const deleteBody = await deleteKey.json() as { service: { permissions: string[] } }
    assert.equal(deleteBody.service.permissions.includes("learning:delete"), true)

    // The pre-existing default key does not inherit the permission.
    const stateAfterGrant = loadState()
    const storedDefaultKey = stateAfterGrant.serviceIntegrations[0]?.keys.find((key) => key.id === KEY_ID_DEFAULT)
    assert.ok(storedDefaultKey)
    assert.equal(storedDefaultKey.permissions.includes("learning:delete"), false)

    // 3. A scoped key that does not list learning:delete never satisfies the delete scope.
    const reviewPermissions = ["service:verify", "service:status:read", "learning:read", "learning:review"]
    const reviewKey = await admin("keys", {
      keyId: KEY_ID_REVIEW,
      accountId,
      permissions: reviewPermissions,
      publicKeyPem: pemOf(pairReview).publicKeyPem,
      expiresAt,
    })
    assert.equal(reviewKey.status, 201, await reviewKey.clone().text())
    const reviewBody = await reviewKey.json() as { service: { permissions: string[] } }
    assert.equal(reviewBody.service.permissions.includes("learning:delete"), false)
    assert.equal(activeKey(KEY_ID_REVIEW, accountId, "learning:delete"), undefined)

    // 4. Enroll an FX1 device and create two owner grants: one with learning:delete, one without.
    const proof = generateKeyPairSync("ed25519")
    const proofPublicKeyPem = proof.publicKey.export({ format: "pem", type: "spki" }).toString()
    const challengeResponse = await admin("challenge", {
      accountId,
      keyId: KEY_ID_DELETE,
      scopes: deleteScopes,
      expiresAt,
      publicKeyPem: proofPublicKeyPem,
    })
    assert.equal(challengeResponse.status, 201)
    const challengeBody = await challengeResponse.json() as { deviceId: string; challenge: string; expiresAt: string }
    const deviceToken = randomBytes(32).toString("base64url")
    const tokenHash = createHash("sha256").update(deviceToken).digest("hex")
    const enrollmentSignature = sign(
      null,
      Buffer.from(JSON.stringify(["FX1-DEVICE-V1", challengeBody.challenge, accountId, challengeBody.deviceId, deleteScopes, challengeBody.expiresAt, tokenHash])),
      proof.privateKey,
    ).toString("base64url")
    const enroll = await admin("enroll", {
      keyId: KEY_ID_DELETE,
      accountId,
      challenge: challengeBody.challenge,
      signature: enrollmentSignature,
      tokenHash,
    })
    assert.equal(enroll.status, 201, await enroll.clone().text())

    const sessionWithDelete = "a".repeat(24)
    const sessionWithoutDelete = "b".repeat(24)
    const workstationId = randomUUID()
    const grantWithDelete = await admin("grant", {
      accountId,
      keyId: KEY_ID_DELETE,
      scopes: deleteScopes,
      deviceId: challengeBody.deviceId,
      expiresAt,
      sessionRef: sessionWithDelete,
      workstationId,
      rememberedDeviceId: null,
    })
    assert.equal(grantWithDelete.status, 201, await grantWithDelete.clone().text())
    const grantWithoutDelete = await admin("grant", {
      accountId,
      keyId: KEY_ID_DELETE,
      scopes: ["learning:read", "learning:review"],
      deviceId: challengeBody.deviceId,
      expiresAt,
      sessionRef: sessionWithoutDelete,
      workstationId,
      rememberedDeviceId: null,
    })
    assert.equal(grantWithoutDelete.status, 201, await grantWithoutDelete.clone().text())

    const deleteEnv = (keyId: string, privateKeyPem: string) => ({
      NODE_ENV: "development",
      SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV: "true",
      SHADOWCORE_ORIGIN: origin,
      SHADOWCORE_SERVICE_KEY_ID: keyId,
      SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
    })
    const ownerSessionWithDelete = { sessionReference: sessionWithDelete, accountId, deviceId: challengeBody.deviceId }
    const ownerSessionWithoutDelete = { sessionReference: sessionWithoutDelete, accountId, deviceId: challengeBody.deviceId }
    const deleteRequest = (env: ReturnType<typeof deleteEnv>, ownerSession: typeof ownerSessionWithDelete) =>
      callShadowcoreLearning("learning/records/delete", {
        accountId,
        deviceId: challengeBody.deviceId,
        deviceToken,
        recordId: randomUUID(),
      }, { env, ownerSession })

    await t.test("explicit learning:delete service permission and owner grant succeed through real HEART", async () => {
      const result = await deleteRequest(deleteEnv(KEY_ID_DELETE, pemOf(pairDelete).privateKeyPem), ownerSessionWithDelete)
      assert.equal(result.state, "response")
      if (result.state === "response") {
        assert.deepEqual(result.payload, { deleted: true })
        assert.equal(result.status, 200)
      }
    })

    await t.test("learning:review alone on the service key is denied by real HEART", async () => {
      const result = await deleteRequest(deleteEnv(KEY_ID_REVIEW, pemOf(pairReview).privateKeyPem), ownerSessionWithDelete)
      assert.equal(result.state, "permission_denied")
    })

    await t.test("an owner grant without learning:delete is denied even when the key is entitled", async () => {
      const result = await deleteRequest(deleteEnv(KEY_ID_DELETE, pemOf(pairDelete).privateKeyPem), ownerSessionWithoutDelete)
      assert.equal(result.state, "permission_denied")
    })

    await t.test("a revoked service key can no longer delete", async () => {
      assert.equal(revokeWhiteHackerKey(KEY_ID_DELETE, actor), true)
      const result = await deleteRequest(deleteEnv(KEY_ID_DELETE, pemOf(pairDelete).privateKeyPem), ownerSessionWithDelete)
      assert.notEqual(result.state, "response")
      assert.ok(result.state === "permission_denied" || result.state === "authentication_failed")
    })

    await t.test("SHADOWCORE source, owner policy and WHITE HACKER scopes agree on the contract", () => {
      const routeIndex = serverSource.indexOf("'/api/integrations/white-hacker/v1/learning/records/:recordId/delete'")
      assert.ok(routeIndex > 0, "PR #15 registers the delete route")
      const routeSource = serverSource.slice(routeIndex, routeIndex + 400)
      assert.ok(routeSource.includes("requireHeart('learning:delete')"))
      assert.equal(/requireHeart\('learning:review'\)/.test(routeSource), false)
      assert.equal(ownerPolicy.VERSION, OWNER_SESSION_ASSERTION_VERSION)
      assert.deepEqual([...ownerPolicy.scopes].sort(), [...OWNER_SESSION_SCOPES].sort())
      assert.equal(ownerPolicy.validScopes(["learning:delete"]), true)
      assert.equal(ownerPolicy.validScopes(["learning:review"]), true)
    })

    t.diagnostic(`verified against SHADOWCORE PR #15 at ${origin}; delete route /api/integrations/white-hacker/v1/learning/records/:recordId/delete`)
  } finally {
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()))
    for (const name of names) {
      if (saved[name] === undefined) delete process.env[name]
      else process.env[name] = saved[name]
    }
    fs.rmSync(dataDir, { recursive: true, force: true })
  }
})
