import assert from "node:assert/strict"
import { createRequire } from "node:module"
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto"
import childProcess from "node:child_process"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import fs from "node:fs"
import { syncBuiltinESMExports } from "node:module"
import os from "node:os"
import path from "node:path"
import test from "node:test"
import { callShadowcoreLearning } from "../lib/shadowcore-client.ts"

const ACCOUNT_ID = `fx1_${"c".repeat(64)}`
const DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
const REQUEST_ID = "bc53c284-0c07-47ea-860f-1dcc1b2eb6d7"
const KEY_ID = "white-hacker-local-integration"
const DEVICE_TOKEN = randomBytes(32).toString("base64url")
const shadowcorePackageUrl = new URL("../../shadow-core/package.json", import.meta.url)
// This suite exercises the real sibling SHADOWCORE routes over loopback. Without that
// separate checkout (for example in a single-repository CI job) it is skipped rather
// than failing on a missing external dependency.
const shadowcoreSiblingMissing = !fs.existsSync(shadowcorePackageUrl)
const shadowcoreRequire = createRequire(shadowcorePackageUrl)
const importShadowcoreModule = (relativePath: string) =>
  import(new URL(relativePath, import.meta.url).href)
type IntegrationState = {
  serviceIntegrations: Array<{ keys: Array<{ id: string; permissions: string[] }> }>
  settings: { supervisorIntervalMs: number }
}
type ServiceAuthModule = {
  provisionWhiteHackerKey(input: {
    keyId: string
    publicKeyPem: string
    expiresAt: string
    actor: unknown
  }): { ok: boolean }
  revokeWhiteHackerKey(keyId: string, actor: unknown): boolean
}
type StoreModule = {
  loadState(): IntegrationState
  updateState(update: (draft: IntegrationState) => void): void
}
type BrainRouteModule = {
  registerWhiteHackerBrainRoute(app: unknown, options: {
    runAccountTransaction: unknown
    serviceAuthTimingObserver?: (phase: string, durationMs: number) => void
    checkInternetConnectivity?: () => Promise<boolean>
    queryBrain?: () => Promise<unknown>
  }): void
}
type NeonStoreModule = { assertValidFx1AccountId(accountId: string): void }
type ExpressRequest = IncomingMessage & { rawBody?: Buffer }
type ExpressResponse = ServerResponse & { status(code: number): ExpressResponse; json(body: unknown): ExpressResponse }
type ExpressHandler = (request: ExpressRequest, response: ExpressResponse, next: (error?: unknown) => void) => void
type ExpressApp = ((request: IncomingMessage, response: ServerResponse) => void) & {
  use(...handlers: ExpressHandler[]): void
}
type ExpressFactory = {
  (): ExpressApp
  json(options: { verify(request: ExpressRequest, response: ExpressResponse, body: Buffer): void }): ExpressHandler
}

test(
  "WHITE HACKER reaches the real SHADOWCORE Brain route over loopback HTTP",
  { skip: shadowcoreSiblingMissing ? "sibling shadow-core checkout is not present" : false },
  async (t) => {
  const originalNodeEnv = process.env.NODE_ENV
  const originalDataDir = process.env.FX1_DATA_DIR
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "fx1-local-brain-integration-"))
  const originalSpawnSync = childProcess.spawnSync
  const originalAppendFileSync = fs.appendFileSync
  const originalRenameSync = fs.renameSync
  const atomicReplaceTimings: number[] = []
  const auditAppendTimings: number[] = []
  const serviceAuthTimings: Array<{ phase: string; durationMs: number }> = []
  const routeTimings: number[] = []
  const responseSerializationTimings: number[] = []
  const transactionTimings: number[] = []
  const providerTimings: number[] = []
  const signatureTimings: number[] = []

  childProcess.spawnSync = ((command: string | URL, ...args: unknown[]) => {
    const isAtomicReplace = String(command).toLowerCase() === "powershell.exe"
    const started = performance.now()
    const result = (originalSpawnSync as (...callArgs: unknown[]) => unknown)(command, ...args)
    if (isAtomicReplace) atomicReplaceTimings.push(performance.now() - started)
    return result
  }) as typeof childProcess.spawnSync
  fs.appendFileSync = ((file: fs.PathLike, ...args: unknown[]) => {
    const isAuditAppend = String(file).endsWith("audit.jsonl")
    const started = performance.now()
    const result = (originalAppendFileSync as (...callArgs: unknown[]) => unknown)(file, ...args)
    if (isAuditAppend) auditAppendTimings.push(performance.now() - started)
    return result
  }) as typeof fs.appendFileSync
  // Windows uses a PowerShell MoveFileEx helper; POSIX uses fs.renameSync. Measure the
  // actual atomic replacement path on the current platform rather than one OS helper.
  fs.renameSync = ((source: fs.PathLike, destination: fs.PathLike) => {
    const isStateReplace = String(destination).endsWith("state.json")
    const started = performance.now()
    const result = (originalRenameSync as (...callArgs: unknown[]) => unknown)(source, destination)
    if (isStateReplace) atomicReplaceTimings.push(performance.now() - started)
    return result
  }) as typeof fs.renameSync
  syncBuiltinESMExports()
  Reflect.set(process.env, "NODE_ENV", "test")
  process.env.FX1_DATA_DIR = path.join(tempRoot, "shadowcore-state")

  let server: ReturnType<typeof createServer> | undefined
  try {
    // These imports capture FX1_DATA_DIR. The test storage adapter is passed only to the real
    // Brain route's persistence boundary; signature and device authentication remain production code.
    const serviceAuth = await importShadowcoreModule("../../shadow-core/server/serviceAuth.ts") as ServiceAuthModule
    const store = await importShadowcoreModule("../../shadow-core/server/store.ts") as StoreModule
    const route = await importShadowcoreModule("../../shadow-core/server/whiteHackerBrainRoute.ts") as BrainRouteModule
    const neonStore = await importShadowcoreModule("../../shadow-core/server/neonStore.ts") as NeonStoreModule
    const express = shadowcoreRequire("express") as ExpressFactory
    const pair = generateKeyPairSync("ed25519")
    const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString()
    const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString()
    const actor = {
      id: "local-integration-operator",
      username: "synthetic-integration-operator",
      role: "admin" as const,
      createdAt: new Date().toISOString(),
    }
    assert.equal(serviceAuth.provisionWhiteHackerKey({
      keyId: KEY_ID,
      publicKeyPem,
      expiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
      actor,
    }).ok, true)

    const expectedTokenHash = createHash("sha256").update(DEVICE_TOKEN).digest("hex")
    const interactions: Array<{ prompt: string; answer: string; requestId?: string }> = []
    let eventRequestId: string | undefined
    let providerCalls = 0
    let providerMode: "success" | "failure" | "delay" = "success"
    let delayMs = 0
    const transactionRunner = async <T>(accountId: string, operation: (client: never) => Promise<T>): Promise<T> => {
      neonStore.assertValidFx1AccountId(accountId)
      const client = {
        query: async (sql: string, params: unknown[] = []) => {
          if (sql.includes("UPDATE fx1_devices")) {
            const authorized = params[0] === ACCOUNT_ID && params[1] === DEVICE_ID && params[2] === expectedTokenHash
            return { rows: authorized ? [{ device_id: DEVICE_ID }] : [], rowCount: authorized ? 1 : 0 }
          }
          if (sql.includes("pg_catalog.pg_attribute")) {
            return { rows: [{ tombstones: true }], rowCount: 1 }
          }
          if (sql.includes("SELECT record_id, title, content")) return { rows: [], rowCount: 0 }
          if (sql.includes("INSERT INTO fx1_brain_interactions")) {
            interactions.push({ prompt: String(params[3]), answer: String(params[4]) })
            return { rows: [], rowCount: 1 }
          }
          if (sql.includes("INSERT INTO fx1_learning_events")) {
            const detail = JSON.parse(String(params[5])) as Record<string, unknown>
            eventRequestId = typeof detail.requestId === "string" ? detail.requestId : undefined
            if (interactions.length) interactions[interactions.length - 1]!.requestId = eventRequestId
            return { rows: [], rowCount: 1 }
          }
          throw new Error("Unexpected SQL in isolated local integration adapter.")
        },
      }
      const started = performance.now()
      try {
        return await operation(client as never)
      } finally {
        transactionTimings.push(performance.now() - started)
      }
    }

    const app = express()
    app.use(express.json({ verify: (request, _response, body) => { request.rawBody = Buffer.from(body) } }))
    app.use(((request, response, next) => {
      const routeStartedAt = performance.now()
      const originalJson = response.json.bind(response)
      response.json = ((body: unknown) => {
        const serializationStartedAt = performance.now()
        const result = originalJson(body)
        responseSerializationTimings.push(performance.now() - serializationStartedAt)
        routeTimings.push(performance.now() - routeStartedAt)
        return result
      }) as ExpressResponse["json"]
      next()
    }) as ExpressHandler)
    route.registerWhiteHackerBrainRoute(app as never, {
      runAccountTransaction: transactionRunner as never,
      serviceAuthTimingObserver: (phase, durationMs) => serviceAuthTimings.push({ phase, durationMs }),
      checkInternetConnectivity: async () => false,
      queryBrain: async () => {
        const providerStartedAt = performance.now()
        providerCalls += 1
        try {
          if (providerMode === "delay") await new Promise((resolve) => setTimeout(resolve, delayMs))
          if (providerMode === "failure") throw new Error("Synthetic provider failure")
          return { content: "local mocked provider response", providerUsed: "test", modelUsed: "fixture" } as never
        } finally {
          providerTimings.push(performance.now() - providerStartedAt)
        }
      },
    })
    server = createServer(app)
    await new Promise<void>((resolve, reject) => {
      server!.once("error", reject)
      server!.listen(0, "127.0.0.1", resolve)
    })
    const address = server.address()
    assert.ok(address && typeof address === "object")
    const origin = `http://127.0.0.1:${address.port}`
    const env = {
      NODE_ENV: "development",
      SHADOWCORE_ORIGIN: origin,
      SHADOWCORE_SERVICE_KEY_ID: KEY_ID,
      SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
      SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV: "true",
    }
    const requestBody = (overrides: Record<string, unknown> = {}) => ({
      accountId: ACCOUNT_ID,
      deviceId: DEVICE_ID,
      deviceToken: DEVICE_TOKEN,
      requestId: REQUEST_ID,
      prompt: "Perform an authorized local integration test",
      ...overrides,
    })
    const elapsedCall = async (
      payload: Record<string, unknown> = requestBody(),
      options: { fetcher?: typeof fetch; nonceFactory?: () => string; now?: () => number; timeoutMs?: number } = {},
    ) => {
      const started = performance.now()
      const authTimingStart = serviceAuthTimings.length
      const atomicTimingStart = atomicReplaceTimings.length
      const auditTimingStart = auditAppendTimings.length
      const routeTimingStart = routeTimings.length
      const responseTimingStart = responseSerializationTimings.length
      const transactionTimingStart = transactionTimings.length
      const providerTimingStart = providerTimings.length
      const signatureTimingStart = signatureTimings.length
      let requestStartedAt: number | undefined
      let httpRequestDurationMs: number | undefined
      let httpStatus: number | undefined
      let responseBody: Record<string, unknown> | undefined
      let transportErrorName: string | undefined
      const sourceFetcher = options.fetcher ?? globalThis.fetch
      const observedFetcher: typeof fetch = async (input, init) => {
        try {
          requestStartedAt = performance.now()
          const response = await sourceFetcher(input, init)
          httpStatus = response.status
          try {
            const parsed: unknown = await response.clone().json()
            if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
              responseBody = parsed as Record<string, unknown>
            }
          } catch {
            // Classification assertions use status and the client result if a response is non-JSON.
          }
          httpRequestDurationMs = performance.now() - requestStartedAt
          return response
        } catch (error) {
          if (requestStartedAt !== undefined) httpRequestDurationMs = performance.now() - requestStartedAt
          transportErrorName = error instanceof Error ? error.name : "UnknownError"
          throw error
        }
      }
      const result = await callShadowcoreLearning("brain/query", payload, {
        env,
        fetcher: observedFetcher,
        nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
        now: options.now,
        onTiming: (phase, durationMs) => {
          if (phase === "signature_generation") signatureTimings.push(durationMs)
        },
        // Test-only allowance for Windows' durable local state replacement; production remains 3s.
        timeoutMs: options.timeoutMs ?? 20_000,
      })
      return {
        result,
        durationMs: performance.now() - started,
        clientPreparationMs: requestStartedAt === undefined ? undefined : requestStartedAt - started,
        httpRequestDurationMs,
        httpStatus,
        responseBody,
        transportErrorName,
        serviceAuthTimings: serviceAuthTimings.slice(authTimingStart),
        atomicReplaceTimings: atomicReplaceTimings.slice(atomicTimingStart),
        auditAppendTimings: auditAppendTimings.slice(auditTimingStart),
        routeDurationMs: routeTimings.slice(routeTimingStart),
        responseSerializationMs: responseSerializationTimings.slice(responseTimingStart),
        transactionTimings: transactionTimings.slice(transactionTimingStart),
        providerTimings: providerTimings.slice(providerTimingStart),
        signatureTimings: signatureTimings.slice(signatureTimingStart),
      }
    }

    await t.test("accepts valid Ed25519 auth, executes account/device auth, and correlates IDs", async () => {
      const before = providerCalls
      const measurement = await elapsedCall()
      const { result, durationMs, httpStatus } = measurement
      assert.equal(result.state, "response")
      assert.equal(httpStatus, 200)
      if (result.state !== "response") return
      const response = result.payload as Record<string, unknown>
      assert.equal(response.requestId, REQUEST_ID)
      assert.match(String(response.interactionId), /^[0-9a-f-]{36}$/i)
      assert.equal(providerCalls, before + 1)
      assert.equal(interactions.at(-1)?.requestId, REQUEST_ID)
      assert.equal(eventRequestId, REQUEST_ID)
      assert.ok(durationMs < 20_000, `local Brain request took ${durationMs.toFixed(0)}ms`)
      t.diagnostic(`successful request timing: ${JSON.stringify({
        request_preparation_before_http_ms: measurement.clientPreparationMs,
        signature_generation_ms: measurement.signatureTimings,
        http_request_ms: measurement.httpRequestDurationMs,
        service_auth_ms: measurement.serviceAuthTimings,
        replay_state_persistence_ms: measurement.serviceAuthTimings.find((item) => item.phase === "replay_state_persistence")?.durationMs,
        windows_atomic_replace_ms: measurement.atomicReplaceTimings,
        audit_persistence_ms: measurement.auditAppendTimings,
        brain_route_to_json_ms: measurement.routeDurationMs,
        account_transaction_adapter_ms: measurement.transactionTimings,
        mocked_brain_provider_ms: measurement.providerTimings,
        response_serialization_ms: measurement.responseSerializationMs,
      })}`)
    })

    await t.test("rejects an invalid signature before provider execution", async () => {
      const before = providerCalls
      const tamperingFetcher: typeof fetch = (input, init) => {
        const headers = new Headers(init?.headers)
        headers.set("x-fx1-signature", randomBytes(64).toString("base64url"))
        return globalThis.fetch(input, { ...init, headers })
      }
      const denied = await elapsedCall(requestBody(), { fetcher: tamperingFetcher })
      assert.equal(denied.result.state, "authentication_failed")
      assert.equal(denied.httpStatus, 401)
      assert.equal(providerCalls, before)
    })

    await t.test("rejects expired signatures before provider execution", async () => {
      const before = providerCalls
      const denied = await elapsedCall(requestBody(), { now: () => Date.now() - 61_000 })
      assert.equal(denied.result.state, "authentication_failed")
      assert.equal(denied.httpStatus, 401)
      assert.equal(providerCalls, before)
    })

    await t.test("accepts once then rejects replayed nonces", async () => {
      const before = providerCalls
      const nonce = "localReplayNonce_1234567890"
      const options = { nonceFactory: () => nonce }
      const accepted = await elapsedCall(requestBody(), options)
      const replayed = await elapsedCall(requestBody(), options)
      assert.equal(accepted.result.state, "response")
      assert.equal(accepted.httpStatus, 200)
      assert.equal(replayed.result.state, "authentication_failed")
      assert.equal(replayed.httpStatus, 401)
      assert.equal(providerCalls, before + 1)
    })

    await t.test("rejects a signed request sent to a different original URL", async () => {
      const before = providerCalls
      const wrongPathFetcher: typeof fetch = (input, init) =>
        globalThis.fetch(new URL("/api/integrations/white-hacker/v1/brain/query?changed=1", String(input)), init)
      const denied = await elapsedCall(requestBody(), { fetcher: wrongPathFetcher })
      assert.equal(denied.result.state, "authentication_failed")
      assert.equal(denied.httpStatus, 401)
      assert.equal(providerCalls, before)
    })

    await t.test("denies a valid key missing brain permission", async () => {
      const before = providerCalls
      const originalPermissions = [...(
        store.loadState().serviceIntegrations[0]?.keys.find((entry) => entry.id === KEY_ID)?.permissions ?? []
      )]
      assert.ok(originalPermissions.length > 0, "test key should start with configured permissions")
      try {
        store.updateState((draft) => {
          const key = draft.serviceIntegrations[0]?.keys.find((entry) => entry.id === KEY_ID)
          if (key) key.permissions = ["service:verify"]
        })
        const denied = await elapsedCall()
        assert.equal(denied.result.state, "permission_denied")
        assert.equal(denied.httpStatus, 403)
        assert.equal(providerCalls, before)
      } finally {
        store.updateState((draft) => {
          const key = draft.serviceIntegrations[0]?.keys.find((entry) => entry.id === KEY_ID)
          if (key) key.permissions = originalPermissions
        })
      }
    })

    await t.test("rejects wrong account, device, and token using the real device authorization function", async () => {
      const before = providerCalls
      for (const payload of [
        requestBody({ accountId: `fx1_${"d".repeat(64)}` }),
        requestBody({ deviceId: "1cfbf96a-60de-4ee0-a711-0e52b1569540" }),
        requestBody({ deviceToken: randomBytes(32).toString("base64url") }),
      ]) {
        const denied = await elapsedCall(payload)
        assert.equal(denied.result.state, "authentication_failed")
        assert.equal(denied.httpStatus, 401)
      }
      assert.equal(providerCalls, before)
    })

    await t.test("returns service-auth unavailable on broken persisted state without calling provider", async () => {
      const statePath = path.join(process.env.FX1_DATA_DIR!, "state.json")
      const validState = fs.readFileSync(statePath)
      const before = providerCalls
      try {
        fs.writeFileSync(statePath, "{broken", "utf8")
        const result = await elapsedCall()
        assert.equal(result.result.state, "service_unavailable")
        assert.equal(result.httpStatus, 503)
        assert.equal(result.responseBody?.error, "Service authentication is temporarily unavailable.")
      } finally {
        fs.writeFileSync(statePath, validState)
      }
      assert.equal(providerCalls, before)
    })

    await t.test("maps provider failure to Brain 503 after successful auth and device authorization", async () => {
      providerMode = "failure"
      const before = providerCalls
      const { result, httpStatus, responseBody } = await elapsedCall()
      assert.equal(result.state, "service_unavailable")
      assert.equal(httpStatus, 503)
      assert.equal(responseBody?.error, "Learning service is temporarily unavailable.")
      assert.equal(providerCalls, before + 1)
      providerMode = "success"
    })

    await t.test("measures the unchanged three-second client timeout against a delayed local Brain", async () => {
      providerMode = "delay"
      delayMs = 3_500
      const before = providerCalls
      const { result, durationMs, httpStatus, transportErrorName } = await elapsedCall(requestBody(), { timeoutMs: 3_000 })
      t.diagnostic(`3-second client deadline observed at ${durationMs.toFixed(0)}ms; request passed auth and reached delayed local Brain`)
      assert.equal(result.state, "service_unavailable")
      if (result.state === "service_unavailable") assert.equal(result.reason, "timeout")
      assert.equal(httpStatus, undefined, "client timeout should occur before an HTTP response")
      assert.equal(transportErrorName, "TimeoutError")
      assert.ok(durationMs >= 2_800 && durationMs < 3_400, `expected ~3000ms, observed ${durationMs.toFixed(0)}ms`)
      assert.equal(providerCalls, before + 1)
      await new Promise((resolve) => setTimeout(resolve, delayMs + 50))
      providerMode = "success"
    })

    await t.test("rejects a revoked service key before provider execution", async () => {
      const before = providerCalls
      assert.equal(serviceAuth.revokeWhiteHackerKey(KEY_ID, actor), true)
      const denied = await elapsedCall()
      assert.equal(denied.result.state, "authentication_failed")
      assert.equal(denied.httpStatus, 401)
      assert.equal(providerCalls, before)
    })

    await t.test("measures ten durable state updates for median and p95", async (t) => {
      const writeDurationsMs: number[] = []
      const replacementStart = atomicReplaceTimings.length
      for (let index = 0; index < 10; index += 1) {
        const started = performance.now()
        store.updateState((draft) => { draft.settings.supervisorIntervalMs += 1 })
        writeDurationsMs.push(performance.now() - started)
      }
      const percentile = (values: number[], fraction: number) => {
        const sorted = [...values].sort((left, right) => left - right)
        const rank = Math.max(1, Math.ceil(sorted.length * fraction))
        return sorted[rank - 1]!
      }
      const median = (values: number[]) => {
        const sorted = [...values].sort((left, right) => left - right)
        const middle = Math.floor(sorted.length / 2)
        return sorted.length % 2 === 0
          ? (sorted[middle - 1]! + sorted[middle]!) / 2
          : sorted[middle]!
      }
      const processDurations = atomicReplaceTimings.slice(replacementStart)
      const nativeCandidatePath = path.join(process.env.FX1_DATA_DIR!, "native-rename-candidate.json")
      fs.writeFileSync(nativeCandidatePath, "{}", { mode: 0o600 })
      const nativeCandidateDurationsMs: number[] = []
      for (let index = 0; index < 10; index += 1) {
        const candidateState = store.loadState()
        candidateState.settings.supervisorIntervalMs += 1
        const candidateBytes = JSON.stringify(candidateState, null, 2)
        const candidateTempPath = `${nativeCandidatePath}.${process.pid}.${index}.tmp`
        const descriptor = fs.openSync(candidateTempPath, "wx", 0o600)
        const started = performance.now()
        try {
          fs.writeFileSync(descriptor, candidateBytes, "utf8")
          fs.fsyncSync(descriptor)
        } finally {
          fs.closeSync(descriptor)
        }
        fs.renameSync(candidateTempPath, nativeCandidatePath)
        nativeCandidateDurationsMs.push(performance.now() - started)
      }
      assert.equal(writeDurationsMs.length, 10)
      assert.equal(processDurations.length, 10)
      assert.doesNotThrow(() => JSON.parse(fs.readFileSync(path.join(process.env.FX1_DATA_DIR!, "state.json"), "utf8")))
      t.diagnostic(`ten state writes: ${JSON.stringify({
        persistence_median_ms: median(writeDurationsMs),
        persistence_p95_ms: percentile(writeDurationsMs, 0.95),
        atomic_replace_process_median_ms: median(processDurations),
        atomic_replace_process_p95_ms: percentile(processDurations, 0.95),
        fs_rename_candidate_full_write_median_ms: median(nativeCandidateDurationsMs),
        fs_rename_candidate_full_write_p95_ms: percentile(nativeCandidateDurationsMs, 0.95),
        fs_rename_candidate_is_not_durability_equivalent: true,
      })}`)
    })
  } finally {
    if (server?.listening) await new Promise<void>((resolve, reject) => server!.close((error) => error ? reject(error) : resolve()))
    if (originalNodeEnv === undefined) Reflect.deleteProperty(process.env, "NODE_ENV")
    else Reflect.set(process.env, "NODE_ENV", originalNodeEnv)
    if (originalDataDir === undefined) delete process.env.FX1_DATA_DIR
    else process.env.FX1_DATA_DIR = originalDataDir
    childProcess.spawnSync = originalSpawnSync
    fs.appendFileSync = originalAppendFileSync
    fs.renameSync = originalRenameSync
    syncBuiltinESMExports()
    fs.rmSync(tempRoot, { recursive: true, force: true })
  }
})
