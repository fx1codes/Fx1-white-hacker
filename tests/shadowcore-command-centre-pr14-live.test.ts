import test from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto"
import { createRequire } from "node:module"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { pathToFileURL } from "node:url"
import {
  fetchCommandCentreStatus,
  sendCommandCentreCommand,
} from "../lib/shadowcore-command-centre.ts"
import {
  COMMAND_CENTRE_COMMANDS_PATH,
  COMMAND_CENTRE_STATUS_PATH,
  callShadowcoreCommandCentre,
} from "../lib/shadowcore-client.ts"

/**
 * Cross-repository contract test against the real SHADOWCORE PR #14
 * `server/commandCentre.ts` route (explicit FX1-COMMAND-CENTRE-V1 envelope at
 * commit 7182221). Opt-in like SHADOWCORE's own `WHITE_HACKER_CHECKOUT` test:
 *
 *   SHADOWCORE_PR14_CHECKOUT=/path/to/shadow-core@7182221 npm test
 *
 * The checkout must be a SHADOWCORE tree containing `server/commandCentre.ts`
 * with dependencies installed. Skipped (not failed) when the checkout is absent.
 */

const checkout = process.env.SHADOWCORE_PR14_CHECKOUT?.trim()
const checkoutReady = Boolean(checkout && fs.existsSync(path.join(checkout, "server", "commandCentre.ts")))
const skip = checkoutReady
  ? false
  : "set SHADOWCORE_PR14_CHECKOUT to a SHADOWCORE PR #14 checkout with dependencies installed"

type ContractServer = {
  close(callback: () => void): void
  once(event: string, callback: () => void): void
  address(): { port: number }
}
type ContractExpressApp = { use(handler: unknown): void; listen(port: number, host: string): ContractServer }
type ContractExpressFactory = {
  (): ContractExpressApp
  json(options?: { verify?: (request: { rawBody?: Buffer }, response: unknown, body: Buffer) => void }): unknown
}
type ContractTransactionClient = { query(sql: string, values: unknown[]): Promise<unknown> }
type ContractTransaction = (id: string, operation: (client: ContractTransactionClient) => Promise<unknown>) => Promise<unknown>

test("WHITE HACKER adapter passes the real SHADOWCORE PR #14 Command Centre route", { skip }, async (t) => {
  const root = checkout as string
  const saved: Record<string, string | undefined> = {}
  const names = ["FX1_DATA_DIR", "FX1_HEART_ACCOUNT_OWNERS", "FX1_ADMIN_PASSCODE", "FX1_SESSION_SECRET", "NODE_ENV"]
  for (const name of names) saved[name] = process.env[name]

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fx1-pr14-contract-"))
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
    const { registerCommandCentre } = await moduleAt("commandCentre.ts") as {
      registerCommandCentre: (
        app: ContractExpressApp,
        track: unknown,
        transaction: ContractTransaction,
        inspect: () => Promise<unknown>,
      ) => void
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
    registerCommandCentre(app, track, transaction, async () => ({
      memory: "unavailable",
      conversation: "unavailable",
      providers: {
        deterministic: "available",
        ollama: "unavailable",
        gemini: "disabled",
        openai: "disabled",
        anthropic: "disabled",
        cerebras: "disabled",
        altare: "disabled",
      },
    }))

    const startedServer = app.listen(0, "127.0.0.1")
    server = startedServer
    await new Promise<void>((resolve) => startedServer.once("listening", resolve))
    const address = startedServer.address()
    const origin = `http://127.0.0.1:${address.port}`

    const admin = (route: string, body: object) =>
      fetch(`${origin}/api/settings/service-integrations/white-hacker/${route}`, {
        method: "POST",
        headers: { authorization: bearer, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      })

    const pair = generateKeyPairSync("ed25519")
    const publicKeyPem = pair.publicKey.export({ format: "pem", type: "spki" }).toString()
    const privateKeyPem = pair.privateKey.export({ format: "pem", type: "pkcs8" }).toString()
    const keyId = "white-hacker-pr14-contract"
    const expiresAt = new Date(Date.now() + 3_600_000).toISOString()
    const scopes = ["brain:query", "learning:read", "devices:read"]
    const permissions = ["service:verify", "service:status:read", ...scopes]

    assert.equal((await admin("keys", { keyId, accountId, permissions, publicKeyPem, expiresAt })).status, 201)

    const proof = generateKeyPairSync("ed25519")
    const proofPublicKeyPem = proof.publicKey.export({ format: "pem", type: "spki" }).toString()
    const challengeResponse = await admin("challenge", { accountId, keyId, scopes, expiresAt, publicKeyPem: proofPublicKeyPem })
    assert.equal(challengeResponse.status, 201)
    const challengeBody = await challengeResponse.json() as { deviceId: string; challenge: string; expiresAt: string }
    const deviceToken = randomBytes(32).toString("base64url")
    const tokenHash = createHash("sha256").update(deviceToken).digest("hex")
    const enrollmentSignature = sign(
      null,
      Buffer.from(JSON.stringify(["FX1-DEVICE-V1", challengeBody.challenge, accountId, challengeBody.deviceId, scopes, challengeBody.expiresAt, tokenHash])),
      proof.privateKey,
    ).toString("base64url")
    const enroll = await admin("enroll", { keyId, accountId, challenge: challengeBody.challenge, signature: enrollmentSignature, tokenHash })
    assert.equal(enroll.status, 201)

    const sessionReference = "a".repeat(24)
    const workstationId = randomUUID()
    const grant = await admin("grant", {
      accountId,
      keyId,
      scopes,
      deviceId: challengeBody.deviceId,
      expiresAt,
      sessionRef: sessionReference,
      workstationId,
      rememberedDeviceId: null,
    })
    assert.equal(grant.status, 201)

    const env = {
      NODE_ENV: "development",
      SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV: "true",
      SHADOWCORE_ORIGIN: origin,
      SHADOWCORE_SERVICE_KEY_ID: keyId,
      SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
      FX1_DEVICE_ID: challengeBody.deviceId,
      FX1_DEVICE_TOKEN: deviceToken,
      FX1_ACCOUNT_ID: accountId,
      SHADOWCORE_COMMAND_CENTRE_ENABLED: "true",
    }
    const ownerSession = { sessionReference, accountId, deviceId: challengeBody.deviceId }

    await t.test("status returns the real explicit V1 envelope with no connectivity claim", async () => {
      const status = await fetchCommandCentreStatus({ env, ownerSession })
      assert.equal(status.state, "verified")
      if (status.state !== "verified") return
      assert.equal(status.version, "FX1-COMMAND-CENTRE-V1")
      assert.equal(status.status, "degraded")
      assert.deepEqual(status.commands, ["verify-device"])
      assert.equal(new Date(status.checkedAt).toISOString(), status.checkedAt)
      assert.equal(status.verification.deploymentCredentialVerification, "verified")
      assert.equal(status.verification.physicalConnectivity, "not_verified")
      assert.equal(JSON.stringify(status).includes(deviceToken), false)
    })

    await t.test("verify-device verifies the selected target workstation through the real PR #14 route", async () => {
      const result = await sendCommandCentreCommand(
        { command: "verify-device", targetDeviceId: workstationId, ownerSession },
        { env },
      )
      assert.equal(result.state, "accepted")
      if (result.state !== "accepted") return
      assert.equal(result.command, "verify-device")
      assert.equal(result.outcome, "verified")
      assert.equal(result.verified, true)
      assert.equal(result.verification.targetDeviceVerification, "verified")
      assert.equal(result.verification.physicalConnectivity, "not_verified")

      // A workstation without an active grant is rejected, not accepted.
      const ungranted = await sendCommandCentreCommand(
        { command: "verify-device", targetDeviceId: randomUUID(), ownerSession },
        { env },
      )
      assert.equal(ungranted.state, "target_rejected")
      if (ungranted.state === "target_rejected") {
        assert.equal(ungranted.outcome, "rejected")
        assert.equal(ungranted.verified, false)
      }
    })

    await t.test("the real route accepts the legacy deployment-only envelope for comparison", async () => {
      const status = await callShadowcoreCommandCentre(
        "status",
        { accountId, deviceId: challengeBody.deviceId, deviceToken },
        { env, ownerSession },
      )
      assert.equal(status.state, "response")
      if (status.state === "response") {
        const payload = status.payload as Record<string, unknown>
        assert.equal(typeof payload.overall, "string")
        assert.equal("version" in payload, false)
      }
      const command = await callShadowcoreCommandCentre(
        "commands",
        { accountId, deviceId: challengeBody.deviceId, deviceToken, command: "verify-device" },
        { env, ownerSession },
      )
      assert.deepEqual(command, { state: "response", payload: { command: "verify-device", verified: true }, status: 200 })
    })

    await t.test("the real route rejects partial V1 envelopes with 400", async () => {
      // version present but requestId missing → partial V1 must not downgrade.
      const status = await callShadowcoreCommandCentre(
        "status",
        { version: "FX1-COMMAND-CENTRE-V1", accountId, deviceId: challengeBody.deviceId, deviceToken },
        { env, ownerSession },
      )
      assert.deepEqual(status, { state: "invalid_request", status: 400 })
      // version present but targetDeviceId missing → partial V1 commands.
      const command = await callShadowcoreCommandCentre(
        "commands",
        { version: "FX1-COMMAND-CENTRE-V1", commandId: randomUUID(), command: "verify-device", accountId, deviceId: challengeBody.deviceId, deviceToken },
        { env, ownerSession },
      )
      assert.deepEqual(command, { state: "invalid_request", status: 400 })
    })

    await t.test("the real route denies a cross-account target credential with 403", async () => {
      const wrongAccount = `fx1_${"c".repeat(64)}`
      const result = await callShadowcoreCommandCentre(
        "status",
        { version: "FX1-COMMAND-CENTRE-V1", requestId: randomUUID(), accountId: wrongAccount, deviceId: challengeBody.deviceId, deviceToken },
        { env, ownerSession: { ...ownerSession, accountId: wrongAccount } },
      )
      assert.equal(result.state, "permission_denied")
    })

    t.diagnostic(`verified against SHADOWCORE PR #14 at ${origin}; routes ${COMMAND_CENTRE_STATUS_PATH} and ${COMMAND_CENTRE_COMMANDS_PATH}`)
  } finally {
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()))
    for (const name of names) {
      if (saved[name] === undefined) delete process.env[name]
      else process.env[name] = saved[name]
    }
    fs.rmSync(dataDir, { recursive: true, force: true })
  }
})
