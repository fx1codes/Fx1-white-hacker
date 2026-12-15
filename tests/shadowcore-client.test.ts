import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, verify, type KeyObject } from "node:crypto"
import test from "node:test"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { ADMIN_COOKIE, ADMIN_EMAIL, createAdminSession } from "../lib/admin-session.ts"
import { POST as reviewLearningRecord } from "../app/api/learning/[recordId]/route.ts"
import { DELETE as deleteLearningRecordRoute } from "../app/api/learning/[recordId]/route.ts"
import { POST as postLearningAction } from "../app/api/learning/route.ts"
import { POST as postAiChat } from "../app/api/ai/chat/route.ts"
import {
  canonicalizeShadowcoreRequest,
  callShadowcoreLearning,
  fetchShadowcoreStatus,
  isShadowcoreFallbackAllowed,
  type ShadowcoreStatus,
} from "../lib/shadowcore-client.ts"
import { getFx1AccountId } from "../lib/fx1-account.ts"
import { readFx1DeviceConfiguration } from "../lib/fx1-device.ts"
import { GET } from "../app/api/shadowcore/status/route.ts"

const SERVICE_ORIGIN = "https://shadowcore.example.test"
const SERVICE_KEY_ID = "test-key-1"
const SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
const { privateKey, publicKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString()
const publicKeyObject = publicKey as KeyObject
type TestEnvironment = {
  NODE_ENV?: string
  SHADOWCORE_ORIGIN?: string
  SHADOWCORE_SERVICE_KEY_ID?: string
  SHADOWCORE_SERVICE_PRIVATE_KEY?: string
  SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV?: string
}
const ENV_NAMES = [
  "NODE_ENV",
  "SHADOWCORE_ORIGIN",
  "SHADOWCORE_SERVICE_KEY_ID",
  "SHADOWCORE_SERVICE_PRIVATE_KEY",
  "SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV",
  "FX1_SESSION_SECRET",
  "FX1_ACCOUNT_ID",
  "FX1_DEVICE_ID",
  "FX1_DEVICE_TOKEN",
  "OPENAI_API_KEY",
] as const
const originalEnv = new Map(ENV_NAMES.map((name) => [name, process.env[name]]))
const originalFetch = globalThis.fetch

function testEnvironment(): TestEnvironment {
  return {
    NODE_ENV: "production",
    SHADOWCORE_ORIGIN: SERVICE_ORIGIN,
    SHADOWCORE_SERVICE_KEY_ID: SERVICE_KEY_ID,
    SHADOWCORE_SERVICE_PRIVATE_KEY: privateKeyPem,
  }
}

function configureRouteEnvironment(): void {
  Reflect.set(process.env, "NODE_ENV", "production")
  process.env.SHADOWCORE_ORIGIN = SERVICE_ORIGIN
  process.env.SHADOWCORE_SERVICE_KEY_ID = SERVICE_KEY_ID
  process.env.SHADOWCORE_SERVICE_PRIVATE_KEY = privateKeyPem
  delete process.env.SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV
  process.env.FX1_SESSION_SECRET = SESSION_SECRET
  process.env.FX1_ACCOUNT_ID = `fx1_${"a".repeat(64)}`
  process.env.FX1_DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
  process.env.FX1_DEVICE_TOKEN = "A".repeat(43)
}

function verificationBody(keyId = SERVICE_KEY_ID): object {
  return {
    authenticated: true,
    serviceId: "white-hacker",
    keyId,
    permissions: ["service:verify", "service:status:read"],
  }
}

function statusBody(checkedAt = new Date().toISOString()): object {
  return { serviceId: "white-hacker", status: "available", checkedAt }
}

function successfulFetcher(
  calls: Array<{ url: URL; init?: RequestInit }> = [],
): typeof fetch {
  return async (input, init) => {
    const url = new URL(String(input))
    calls.push({ url, init })
    if (url.pathname.endsWith("/auth/verify")) return Response.json(verificationBody())
    return Response.json(statusBody())
  }
}

function adminRequest(options: {
  cookie?: string
  origin?: string
  authorization?: string
} = {}): NextRequest {
  const headers = new Headers()
  headers.set("origin", options.origin ?? "https://white-hacker.example.test")
  if (options.cookie) headers.set("cookie", options.cookie)
  if (options.authorization) headers.set("authorization", options.authorization)
  headers.set("x-fx1-signature", "attacker-controlled-inbound-header")
  headers.set("x-arbitrary-inbound-header", "must-not-be-forwarded")
  return new NextRequest("https://white-hacker.example.test/api/shadowcore/status", { headers })
}

function validAdminCookie(): string {
  return `${ADMIN_COOKIE}=${createAdminSession(ADMIN_EMAIL)}`
}

test.afterEach(() => {
  for (const name of ENV_NAMES) {
    const original = originalEnv.get(name)
    if (original === undefined) Reflect.deleteProperty(process.env, name)
    else Reflect.set(process.env, name, original)
  }
  globalThis.fetch = originalFetch
})

test("configured FX1 account IDs are validated and rejected rather than silently remapped", () => {
  process.env.FX1_ACCOUNT_ID = ` fx1_${"a".repeat(64)} `
  assert.equal(getFx1AccountId(), `fx1_${"a".repeat(64)}`)
  process.env.FX1_ACCOUNT_ID = "invalid"
  assert.throws(() => getFx1AccountId(), /FX1_ACCOUNT_ID must be set/)
  process.env.FX1_ACCOUNT_ID = ""
  assert.throws(() => getFx1AccountId(), /FX1_ACCOUNT_ID must be set/)
})

test("device credentials require an explicit account and SHADOWCORE-issued UUID/token shape", () => {
  for (const name of ["FX1_ACCOUNT_ID", "FX1_DEVICE_ID", "FX1_DEVICE_TOKEN"]) delete process.env[name]
  assert.deepEqual(readFx1DeviceConfiguration(), { state: "missing" })
  process.env.FX1_ACCOUNT_ID = `fx1_${"a".repeat(64)}`
  process.env.FX1_DEVICE_ID = "not-a-device-uuid"
  process.env.FX1_DEVICE_TOKEN = "token"
  assert.deepEqual(readFx1DeviceConfiguration(), { state: "invalid" })
  process.env.FX1_DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
  process.env.FX1_DEVICE_TOKEN = "A".repeat(43)
  assert.deepEqual(readFx1DeviceConfiguration(), {
    state: "configured",
    credential: { accountId: process.env.FX1_ACCOUNT_ID, deviceId: process.env.FX1_DEVICE_ID, deviceToken: process.env.FX1_DEVICE_TOKEN },
  })
})

test("Training Centre cannot issue its own device credentials", async () => {
  configureRouteEnvironment()
  let forwarded = false
  globalThis.fetch = async () => { forwarded = true; return Response.json({ deviceToken: "must-not-exist" }) }
  const response = await postLearningAction(new NextRequest("https://white-hacker.example.test/api/learning", {
    method: "POST",
    headers: { cookie: validAdminCookie(), origin: "https://white-hacker.example.test", "content-type": "application/json" },
    body: JSON.stringify({ action: "register-device", label: "synthetic" }),
  }))
  assert.equal(response.status, 400)
  assert.equal(forwarded, false)
  assert.doesNotMatch(await response.text(), /deviceToken/i)
})

test("canonical signing covers method, original URL, timestamp, nonce, and raw body hash", () => {
  const rawBody = Buffer.from('{"sample":true}', "utf8")
  const payload = canonicalizeShadowcoreRequest({
    serviceId: "white-hacker",
    keyId: SERVICE_KEY_ID,
    method: "get",
    originalUrl: "/api/integrations/white-hacker/v1/status?mode=full",
    timestamp: "1790000000",
    nonce: "ABCDEFGHIJKLMNOPQRSTUV",
    rawBody,
  })
  const expected = JSON.stringify([
    "FX1-SERVICE-REQUEST-V1",
    "white-hacker",
    SERVICE_KEY_ID,
    "GET",
    "/api/integrations/white-hacker/v1/status?mode=full",
    "1790000000",
    "ABCDEFGHIJKLMNOPQRSTUV",
    createHash("sha256").update(rawBody).digest("hex"),
  ])
  assert.equal(payload.toString("utf8"), expected)
})

test("signed status checks call both exact GET endpoints with fresh nonces and valid signatures", async () => {
  const calls: Array<{ url: URL; init?: RequestInit }> = []
  const result = await fetchShadowcoreStatus({
    env: testEnvironment(),
    fetcher: successfulFetcher(calls),
  })

  assert.equal(result.state, "verified")
  assert.deepEqual(calls.map(({ url }) => url.toString()), [
    `${SERVICE_ORIGIN}/api/integrations/white-hacker/v1/auth/verify`,
    `${SERVICE_ORIGIN}/api/integrations/white-hacker/v1/status`,
  ])
  const nonces: string[] = []
  for (const { url, init } of calls) {
    assert.equal(init?.method, "GET")
    assert.equal(init?.cache, "no-store")
    assert.equal(init?.credentials, "omit")
    assert.equal(init?.redirect, "error")
    assert.ok(init?.signal instanceof AbortSignal)
    const headers = new Headers(init?.headers)
    assert.equal(headers.get("x-fx1-service-id"), "white-hacker")
    assert.equal(headers.get("x-fx1-key-id"), SERVICE_KEY_ID)
    assert.match(headers.get("x-fx1-timestamp") ?? "", /^\d{10}$/)
    const nonce = headers.get("x-fx1-nonce") ?? ""
    assert.match(nonce, /^[A-Za-z0-9_-]{22,128}$/)
    nonces.push(nonce)

    const signature = headers.get("x-fx1-signature") ?? ""
    const canonical = canonicalizeShadowcoreRequest({
      serviceId: "white-hacker",
      keyId: SERVICE_KEY_ID,
      method: "GET",
      originalUrl: url.pathname + url.search,
      timestamp: headers.get("x-fx1-timestamp") ?? "",
      nonce,
      rawBody: Buffer.alloc(0),
    })
    assert.equal(verify(null, canonical, publicKeyObject, Buffer.from(signature, "base64url")), true)
  }
  assert.notEqual(nonces[0], nonces[1])
})

test("learning calls sign the exact method, path, raw JSON payload, and never forward caller credentials", async () => {
  const body = { accountId: `fx1_${"a".repeat(64)}`, deviceId: "device", note: "test" }
  let captured: { url: URL; init?: RequestInit } | undefined
  const result = await callShadowcoreLearning("learning/feedback", body, {
    env: testEnvironment(),
    fetcher: async (input, init) => {
      captured = { url: new URL(String(input)), init }
      return Response.json({ accepted: true }, { status: 201 })
    },
    nonceFactory: () => "ABCDEFGHIJKLMNOPQRSTUVWX",
  })

  assert.equal(result.state, "response")
  assert.equal(result.status, 201)
  assert.equal(captured?.url.pathname, "/api/integrations/white-hacker/v1/learning/feedback")
  assert.equal(captured?.init?.method, "POST")
  assert.equal(captured?.init?.credentials, "omit")
  assert.equal(captured?.init?.redirect, "error")
  const headers = new Headers(captured?.init?.headers)
  const rawBody = Buffer.from(String(captured?.init?.body), "utf8")
  assert.equal(headers.get("authorization"), null)
  const canonical = canonicalizeShadowcoreRequest({
    serviceId: "white-hacker",
    keyId: SERVICE_KEY_ID,
    method: "POST",
    originalUrl: "/api/integrations/white-hacker/v1/learning/feedback",
    timestamp: headers.get("x-fx1-timestamp") ?? "",
    nonce: headers.get("x-fx1-nonce") ?? "",
    rawBody,
  })
  assert.equal(
    verify(null, canonical, publicKeyObject, Buffer.from(headers.get("x-fx1-signature") ?? "", "base64url")),
    true,
  )
})

test("Brain HTTP outcomes have explicit classifications and fallback decisions", async (t) => {
  const cases = [
    [400, "invalid_request", false], [401, "authentication_failed", false],
    [403, "permission_denied", false], [404, "endpoint_not_found", false],
    [429, "rate_limited", false], [500, "upstream_error", false],
    [502, "upstream_error", false], [503, "service_unavailable", false],
    [504, "service_unavailable", false],
  ] as const
  for (const [status, classification, fallback] of cases) {
    await t.test(`HTTP ${status}`, async () => {
      const result = await callShadowcoreLearning("brain/query", {}, {
        env: testEnvironment(), fetcher: async () => new Response(null, { status }),
      })
      assert.equal(result.state, classification)
      assert.equal(isShadowcoreFallbackAllowed(result), fallback)
    })
  }
})

test("Brain transport, timeout, malformed response, and configuration outcomes classify safely", async (t) => {
  const cases: Array<{ name: string; fetcher: typeof fetch; expected: string; fallback: boolean }> = [
    { name: "network failure", fetcher: async () => { throw new TypeError("offline") }, expected: "service_unavailable", fallback: false },
    { name: "timeout", fetcher: async () => { throw new DOMException("deadline", "TimeoutError") }, expected: "service_unavailable", fallback: false },
    { name: "malformed JSON", fetcher: async () => new Response("{", { status: 200 }), expected: "protocol_error", fallback: false },
  ]
  for (const item of cases) await t.test(item.name, async () => {
    const result = await callShadowcoreLearning("brain/query", {}, { env: testEnvironment(), fetcher: item.fetcher })
    assert.equal(result.state, item.expected)
    assert.equal(isShadowcoreFallbackAllowed(result), item.fallback)
  })
  await t.test("explicitly unconfigured", async () => {
    const result = await callShadowcoreLearning("brain/query", {}, { env: {} })
    assert.equal(result.state, "not_configured")
    assert.equal(isShadowcoreFallbackAllowed(result), true)
  })
  await t.test("partial configuration", async () => {
    const result = await callShadowcoreLearning("brain/query", {}, { env: { SHADOWCORE_ORIGIN: SERVICE_ORIGIN } })
    assert.equal(result.state, "configuration_error")
    assert.equal(isShadowcoreFallbackAllowed(result), false)
  })
})

test("automatic AI chat sends an Ed25519-signed Brain request and returns the correlated response", async () => {
  configureRouteEnvironment()
  process.env.FX1_ACCOUNT_ID = `fx1_${"b".repeat(64)}`
  process.env.FX1_DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
  process.env.FX1_DEVICE_TOKEN = "A".repeat(43)
  let callCount = 0
  globalThis.fetch = async (input, init) => {
    callCount += 1
    const url = new URL(String(input))
    assert.equal(url.pathname, "/api/integrations/white-hacker/v1/brain/query")
    assert.equal(init?.method, "POST")
    assert.equal(init?.credentials, "omit")
    assert.equal(init?.redirect, "error")
    const headers = new Headers(init?.headers)
    const rawBody = Buffer.from(String(init?.body), "utf8")
    const requestBody = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>
    const canonical = canonicalizeShadowcoreRequest({
      serviceId: "white-hacker",
      keyId: SERVICE_KEY_ID,
      method: "POST",
      originalUrl: url.pathname,
      timestamp: headers.get("x-fx1-timestamp") ?? "",
      nonce: headers.get("x-fx1-nonce") ?? "",
      rawBody,
    })
    assert.equal(verify(null, canonical, publicKeyObject, Buffer.from(headers.get("x-fx1-signature") ?? "", "base64url")), true)
    assert.equal(requestBody.accountId, process.env.FX1_ACCOUNT_ID)
    assert.equal(requestBody.deviceId, "c5de6209-fc31-4f58-9903-3e81170ab8d7")
    assert.equal(requestBody.deviceToken, "A".repeat(43))
    assert.match(String(requestBody.requestId), /^[0-9a-f-]{36}$/i)
    assert.match(String(requestBody.prompt), /user: summarize this/)
    return Response.json({
      requestId: requestBody.requestId,
      interactionId: "brain-interaction-test",
      message: { content: "Brain mock response", providerUsed: "openai", modelUsed: "test-model" },
    })
  }

  const response = await postAiChat(new NextRequest("https://white-hacker.example.test/api/ai/chat", {
    method: "POST",
    headers: { cookie: validAdminCookie(), "content-type": "application/json" },
    body: JSON.stringify({ provider: "auto", messages: [{ role: "user", content: "summarize this" }] }),
  }))
  const payload = await response.json() as Record<string, unknown>
  assert.equal(callCount, 1)
  assert.equal(response.status, 200)
  assert.equal(payload.backend, "shadowcore")
  assert.equal(payload.content, "Brain mock response")
  assert.equal(payload.interactionId, "brain-interaction-test")
})

test("Training Centre Brain action adds a server-generated request ID", async () => {
  configureRouteEnvironment()
  process.env.FX1_ACCOUNT_ID = `fx1_${"c".repeat(64)}`
  process.env.FX1_DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
  process.env.FX1_DEVICE_TOKEN = "B".repeat(43)
  let body: Record<string, unknown> | undefined
  globalThis.fetch = async (_input, init) => {
    body = JSON.parse(String(init?.body)) as Record<string, unknown>
    return Response.json({ requestId: body.requestId, message: { content: "test" } })
  }
  const response = await postLearningAction(new NextRequest("https://white-hacker.example.test/api/learning", {
    method: "POST",
    headers: { cookie: validAdminCookie(), origin: "https://white-hacker.example.test", "content-type": "application/json" },
    body: JSON.stringify({
      action: "brain-query", prompt: "synthetic request", accountId: "attacker-account",
      deviceId: "attacker-device", deviceToken: "attacker-token", requestId: "attacker-request",
    }),
  }))
  assert.equal(response.status, 200)
  assert.match(String(body?.requestId), /^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i)
  assert.equal(body?.accountId, process.env.FX1_ACCOUNT_ID)
  assert.equal(body?.deviceId, "c5de6209-fc31-4f58-9903-3e81170ab8d7")
  assert.equal(body?.deviceToken, "B".repeat(43))
  assert.equal(body?.prompt, "synthetic request")
})

test("automatic AI chat does not fall back to a provider on SHADOWCORE permission denial", async () => {
  configureRouteEnvironment()
  process.env.FX1_DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
  process.env.FX1_DEVICE_TOKEN = "A".repeat(43)
  process.env.OPENAI_API_KEY = "must-not-be-used"
  let callCount = 0
  globalThis.fetch = async () => {
    callCount += 1
    return new Response(null, { status: 403 })
  }

  const response = await postAiChat(new NextRequest("https://white-hacker.example.test/api/ai/chat", {
    method: "POST",
    headers: { cookie: validAdminCookie(), "content-type": "application/json" },
    body: JSON.stringify({ provider: "auto", messages: [{ role: "user", content: "authorized request" }] }),
  }))
  const payload = await response.json() as Record<string, unknown>
  assert.equal(response.status, 502)
  assert.equal(callCount, 1)
  assert.match(String(payload.error), /authorization failed/i)
})

test("automatic AI chat does not fall back when configured Brain is unavailable", async (t) => {
  const cases = [
    [400, false], [401, false], [403, false], [404, false], [429, false],
    [500, false], [502, false], [503, false], [504, false],
  ] as const
  for (const [status, fallbackAllowed] of cases) await t.test(`HTTP ${status}`, async () => {
    configureRouteEnvironment()
    process.env.FX1_DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
    process.env.FX1_DEVICE_TOKEN = "A".repeat(43)
    process.env.OPENAI_API_KEY = "generated-test-key"
    let callCount = 0
    globalThis.fetch = async (input) => {
      callCount += 1
      if (callCount === 1) return new Response(null, { status })
      assert.equal(new URL(String(input)).hostname, "api.openai.com")
      return Response.json({ choices: [{ message: { content: "provider fallback" } }] })
    }
    const response = await postAiChat(new NextRequest("https://white-hacker.example.test/api/ai/chat", {
      method: "POST", headers: { cookie: validAdminCookie(), "content-type": "application/json" },
      body: JSON.stringify({ provider: "auto", messages: [{ role: "user", content: "Perform an authorized security review" }] }),
    }))
    const result = await response.json() as Record<string, unknown>
    assert.equal(callCount, fallbackAllowed ? 2 : 1, JSON.stringify({ status: response.status, result }))
    assert.equal(response.status, status === 429 ? 429 : 502)
    assert.equal(result.backend, undefined)
  })
})

test("automatic AI chat rejects missing and mismatched Brain request IDs without fallback", async (t) => {
  for (const correlation of ["missing", "mismatched"] as const) await t.test(correlation, async () => {
    configureRouteEnvironment()
    process.env.FX1_DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
    process.env.FX1_DEVICE_TOKEN = "A".repeat(43)
    process.env.OPENAI_API_KEY = "must-not-be-used"
    let callCount = 0
    globalThis.fetch = async () => {
      callCount += 1
      return Response.json({
        ...(correlation === "missing" ? {} : { requestId: "not-the-request" }),
        interactionId: "interaction-test", message: { content: "untrusted" },
      })
    }
    const response = await postAiChat(new NextRequest("https://white-hacker.example.test/api/ai/chat", {
      method: "POST", headers: { cookie: validAdminCookie(), "content-type": "application/json" },
      body: JSON.stringify({ provider: "auto", messages: [{ role: "user", content: "query" }] }),
    }))
    assert.equal(response.status, 502)
    assert.equal(callCount, 1)
    assert.match(String((await response.json() as Record<string, unknown>).error), /uncorrelated/i)
  })
})

test("a new attempt after authentication failure signs with a fresh nonce", async () => {
  const nonces = [
    "ABCDEFGHIJKLMNOPQRSTUVWX",
    "ZYXWVUTSRQPONMLKJIHGFEDC",
    "ABCDEFGH12345678abcdefgh",
  ]
  const captured: string[] = []
  let firstCall = true
  const fetcher: typeof fetch = async (input, init) => {
    captured.push(new Headers(init?.headers).get("x-fx1-nonce") ?? "")
    if (firstCall) {
      firstCall = false
      return new Response(null, { status: 401 })
    }
    return String(input).endsWith("/auth/verify")
      ? Response.json(verificationBody())
      : Response.json(statusBody())
  }
  const nonceFactory = () => {
    const nonce = nonces.shift()
    if (!nonce) throw new Error("Test nonce sequence exhausted.")
    return nonce
  }

  const failed = await fetchShadowcoreStatus({ env: testEnvironment(), fetcher, nonceFactory })
  const nextAttempt = await fetchShadowcoreStatus({ env: testEnvironment(), fetcher, nonceFactory })

  assert.equal(failed.state, "authentication_failed")
  assert.equal(nextAttempt.state, "verified")
  assert.notEqual(captured[0], captured[1])
  assert.notEqual(captured[1], captured[2])
})

test("missing, invalid, and non-HTTPS production configuration is not configured", async () => {
  let fetchCalled = false
  const fetcher: typeof fetch = async () => {
    fetchCalled = true
    return Response.json({})
  }
  const base = testEnvironment()
  const cases: TestEnvironment[] = [
    { NODE_ENV: "production" },
    { ...base, SHADOWCORE_SERVICE_PRIVATE_KEY: "not a private key" },
    { ...base, SHADOWCORE_ORIGIN: "http://127.0.0.1:3000" },
  ]

  for (const env of cases) {
    const result = await fetchShadowcoreStatus({ env, fetcher })
    assert.deepEqual(result, { state: "not_configured" })
  }
  assert.equal(fetchCalled, false)
})

test("HTTP is accepted only with explicit loopback development opt-in", async () => {
  const result = await fetchShadowcoreStatus({
    env: {
      ...testEnvironment(),
      ["NODE_ENV"]: "development",
      SHADOWCORE_ORIGIN: "http://127.0.0.1:3000",
      SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV: "true",
    },
    fetcher: successfulFetcher(),
  })
  assert.equal(result.state, "verified")
})

test("upstream 401 and 403 map to generic authentication failure", async (t) => {
  for (const status of [401, 403]) {
    await t.test(`HTTP ${status}`, async () => {
      const result = await fetchShadowcoreStatus({
        env: testEnvironment(),
        fetcher: async () => new Response(null, { status }),
      })
      assert.deepEqual(result, { state: "authentication_failed" })
    })
  }
})

test("upstream 503, network failure, timeout, and redirect rejection never verify", async (t) => {
  await t.test("503 on the status endpoint", async () => {
    let calls = 0
    const result = await fetchShadowcoreStatus({
      env: testEnvironment(),
      fetcher: async () => {
        calls += 1
        return calls === 1 ? Response.json(verificationBody()) : new Response(null, { status: 503 })
      },
    })
    assert.equal(result.state, "service_unavailable")
  })

  await t.test("network failure", async () => {
    const result = await fetchShadowcoreStatus({
      env: testEnvironment(),
      fetcher: async () => { throw new TypeError("network failure") },
    })
    assert.equal(result.state, "service_unavailable")
  })

  await t.test("timeout", async () => {
    const result = await fetchShadowcoreStatus({
      env: testEnvironment(),
      timeoutMs: 5,
      fetcher: async (_input, init) => new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("timed out")), { once: true })
      }),
    })
    assert.equal(result.state, "service_unavailable")
  })

  await t.test("redirect rejection", async () => {
    let redirectMode: RequestRedirect | undefined
    const result = await fetchShadowcoreStatus({
      env: testEnvironment(),
      fetcher: async (_input, init) => {
        redirectMode = init?.redirect
        throw new TypeError("redirect rejected")
      },
    })
    assert.equal(redirectMode, "error")
    assert.equal(result.state, "service_unavailable")
  })
})

test("malformed JSON, invalid response shapes, and stale status never report verified", async (t) => {
  await t.test("malformed verification JSON", async () => {
    const result = await fetchShadowcoreStatus({
      env: testEnvironment(),
      fetcher: async () => new Response("{invalid", { headers: { "content-type": "application/json" } }),
    })
    assert.equal(result.state, "service_unavailable")
  })

  await t.test("malformed verification shape", async () => {
    const result = await fetchShadowcoreStatus({
      env: testEnvironment(),
      fetcher: async () => Response.json({ authenticated: true, serviceId: "wrong" }),
    })
    assert.equal(result.state, "service_unavailable")
  })

  await t.test("malformed status shape", async () => {
    let calls = 0
    const result = await fetchShadowcoreStatus({
      env: testEnvironment(),
      fetcher: async () => {
        calls += 1
        return calls === 1 ? Response.json(verificationBody()) : Response.json({ status: "available" })
      },
    })
    assert.equal(result.state, "service_unavailable")
  })

  await t.test("old status is stale", async () => {
    let calls = 0
    const result = await fetchShadowcoreStatus({
      env: testEnvironment(),
      fetcher: async () => {
        calls += 1
        return calls === 1
          ? Response.json(verificationBody())
          : Response.json(statusBody(new Date(Date.now() - 91_000).toISOString()))
      },
    })
    assert.equal(result.state, "stale")
  })
})

test("status route rejects requests without an admin session", async () => {
  configureRouteEnvironment()
  let fetchCalled = false
  globalThis.fetch = async () => {
    fetchCalled = true
    return Response.json({})
  }

  const response = await GET(adminRequest())
  assert.equal(response.status, 401)
  assert.equal(response.headers.get("cache-control"), "no-store")
  assert.equal(fetchCalled, false)
})

test("status route rejects cross-origin requests", async () => {
  configureRouteEnvironment()
  let fetchCalled = false
  globalThis.fetch = async () => {
    fetchCalled = true
    return Response.json({})
  }

  const response = await GET(adminRequest({ cookie: validAdminCookie(), origin: "https://attacker.example" }))
  assert.equal(response.status, 403)
  assert.equal(fetchCalled, false)
})

test("status route does not forward browser credentials or expose service secrets", async () => {
  configureRouteEnvironment()
  const calls: Array<{ url: URL; init?: RequestInit }> = []
  globalThis.fetch = successfulFetcher(calls)
  const request = adminRequest({
    cookie: `${validAdminCookie()}; other=browser-cookie`,
    authorization: "Bearer human-operator-token",
  })

  const response = await GET(request)
  const responseText = await response.text()
  const responseBody = JSON.parse(responseText) as ShadowcoreStatus
  assert.equal(response.status, 200)
  assert.equal(response.headers.get("cache-control"), "no-store")
  assert.equal(responseBody.state, "verified")
  if (responseBody.state === "verified") {
    assert.equal(responseBody.serviceId, "white-hacker")
    assert.equal(responseBody.status, "available")
    assert.ok(Number.isFinite(Date.parse(responseBody.checkedAt)))
  }
  assert.equal(responseText.includes(privateKeyPem), false)
  assert.equal(responseText.includes("X-FX1-Signature"), false)
  assert.equal(calls.length, 2)

  const signatures: string[] = []
  for (const { init } of calls) {
    const headers = new Headers(init?.headers)
    assert.equal(headers.has("cookie"), false)
    assert.equal(headers.has("authorization"), false)
    assert.equal(headers.has("x-arbitrary-inbound-header"), false)
    assert.notEqual(headers.get("x-fx1-signature"), "attacker-controlled-inbound-header")
    signatures.push(headers.get("x-fx1-signature") ?? "")
    assert.deepEqual([...headers.keys()].sort(), [
      "accept",
      "x-fx1-key-id",
      "x-fx1-nonce",
      "x-fx1-service-id",
      "x-fx1-signature",
      "x-fx1-timestamp",
    ])
  }
  assert.ok(signatures.every((signature) => !responseText.includes(signature)))
})

test("knowledge review preserves upstream permission-denied status", async () => {
  configureRouteEnvironment()
  process.env.FX1_DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
  process.env.FX1_DEVICE_TOKEN = "C".repeat(43)
  globalThis.fetch = async () => new Response(null, { status: 403 })
  const request = new NextRequest("https://white-hacker.example.test/api/learning/record-1", {
    method: "POST",
    headers: {
      origin: "https://white-hacker.example.test",
      cookie: validAdminCookie(),
      "content-type": "application/json",
    },
    body: JSON.stringify({ decision: "approve" }),
  })

  const response = await reviewLearningRecord(request, {
    params: Promise.resolve({ recordId: "record-1" }),
  })

  assert.equal(response.status, 403)
})

test("learning deletion forwards only server-side account and enrolled device identity", async () => {
  configureRouteEnvironment()
  process.env.FX1_ACCOUNT_ID = `fx1_${"d".repeat(64)}`
  process.env.FX1_DEVICE_ID = "c5de6209-fc31-4f58-9903-3e81170ab8d7"
  process.env.FX1_DEVICE_TOKEN = "B".repeat(43)
  let forwardedUrl = ""
  let forwarded: Record<string, unknown> = {}
  globalThis.fetch = async (input, init) => {
    forwardedUrl = new URL(String(input)).pathname
    forwarded = JSON.parse(String(init?.body)) as Record<string, unknown>
    return Response.json({ deleted: true })
  }
  const response = await deleteLearningRecordRoute(new NextRequest("https://white-hacker.example.test/api/learning/123e4567-e89b-42d3-a456-426614174001", {
    method: "DELETE",
    headers: { origin: "https://white-hacker.example.test", cookie: validAdminCookie() },
  }), { params: Promise.resolve({ recordId: "123e4567-e89b-42d3-a456-426614174001" }) })
  assert.equal(response.status, 200)
  assert.equal(forwardedUrl, "/api/integrations/white-hacker/v1/learning/records/123e4567-e89b-42d3-a456-426614174001/delete")
  assert.equal(forwarded.accountId, process.env.FX1_ACCOUNT_ID)
  assert.equal(forwarded.deviceId, "c5de6209-fc31-4f58-9903-3e81170ab8d7")
  assert.equal(forwarded.deviceToken, "B".repeat(43))
})
