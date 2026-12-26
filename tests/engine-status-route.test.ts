import assert from "node:assert/strict"
import test from "node:test"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { createAdminSession } from "../lib/admin-session.ts"
import { GET } from "../app/api/engine/status/route.ts"

const ORIGINAL_TOKEN = process.env.FX1_LOCAL_API_TOKEN
const ORIGINAL_SESSION_SECRET = process.env.FX1_SESSION_SECRET
const ORIGINAL_ADMIN_EMAIL = process.env.FX1_ADMIN_EMAIL
const ORIGINAL_FETCH = global.fetch
const ORIGINAL_VERCEL = process.env.VERCEL
const ORIGINAL_VERCEL_ENV = process.env.VERCEL_ENV
const ORIGINAL_ENGINE_URL = process.env.FX1_ENGINE_URL
const ORIGINAL_TRUSTED_ORIGINS = process.env.FX1_ENGINE_TRUSTED_ORIGINS
const TEST_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
const TEST_ADMIN_EMAIL = "fx1faucet@gmail.com"

function createRequest(cookie?: string) {
  const headers = new Headers({ origin: "http://localhost:3000" })
  if (cookie) headers.set("cookie", cookie)
  return new NextRequest("http://localhost:3000/api/engine/status", { headers })
}

async function adminCookie() {
  process.env.FX1_SESSION_SECRET = TEST_SESSION_SECRET
  process.env.FX1_ADMIN_EMAIL = TEST_ADMIN_EMAIL
  return `fx1_admin_session=${await createAdminSession(TEST_ADMIN_EMAIL)}`
}

test.afterEach(() => {
  if (ORIGINAL_TOKEN === undefined) {
    delete process.env.FX1_LOCAL_API_TOKEN
  } else {
    process.env.FX1_LOCAL_API_TOKEN = ORIGINAL_TOKEN
  }
  if (ORIGINAL_SESSION_SECRET === undefined) {
    delete process.env.FX1_SESSION_SECRET
  } else {
    process.env.FX1_SESSION_SECRET = ORIGINAL_SESSION_SECRET
  }
  if (ORIGINAL_ADMIN_EMAIL === undefined) {
    delete process.env.FX1_ADMIN_EMAIL
  } else {
    process.env.FX1_ADMIN_EMAIL = ORIGINAL_ADMIN_EMAIL
  }
  global.fetch = ORIGINAL_FETCH
  if (ORIGINAL_VERCEL === undefined) delete process.env.VERCEL
  else process.env.VERCEL = ORIGINAL_VERCEL
  if (ORIGINAL_VERCEL_ENV === undefined) delete process.env.VERCEL_ENV
  else process.env.VERCEL_ENV = ORIGINAL_VERCEL_ENV
  if (ORIGINAL_ENGINE_URL === undefined) delete process.env.FX1_ENGINE_URL
  else process.env.FX1_ENGINE_URL = ORIGINAL_ENGINE_URL
  if (ORIGINAL_TRUSTED_ORIGINS === undefined) delete process.env.FX1_ENGINE_TRUSTED_ORIGINS
  else process.env.FX1_ENGINE_TRUSTED_ORIGINS = ORIGINAL_TRUSTED_ORIGINS
})

test("engine status rejects requests without an admin session", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  let fetchCalled = false
  global.fetch = async () => {
    fetchCalled = true
    return new Response()
  }

  const response = await GET(createRequest())

  assert.equal(response.status, 401)
  assert.equal(fetchCalled, false)
  assert.equal(response.headers.get("cache-control"), "no-store")
})

test("admin engine status requests forward the server-side token", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  const fetchCalls: Array<{ input: string; init?: RequestInit }> = []
  global.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    fetchCalls.push({ input: String(input), init })
    return new Response(JSON.stringify({ status: "ready", version: "test" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    })
  }

  const response = await GET(createRequest(await adminCookie()))

  assert.equal(response.status, 200)
  assert.equal(fetchCalls.length, 1)
  assert.match(fetchCalls[0].input, /\/api\/v1\/health$/)
  assert.equal(
    (fetchCalls[0].init?.headers as Record<string, string>)?.Authorization,
    "Bearer local-test-token",
  )
})

test("engine status reports a missing token without calling the engine", async () => {
  delete process.env.FX1_LOCAL_API_TOKEN
  let fetchCalled = false
  global.fetch = async () => {
    fetchCalled = true
    return new Response()
  }

  const response = await GET(createRequest(await adminCookie()))
  const body = await response.json()

  assert.equal(response.status, 503)
  assert.equal(body.code, "engine_token_missing")
  assert.equal(fetchCalled, false)
  assert.equal(JSON.stringify(body).includes("local-test-token"), false)
})

test("engine status reports an invalid engine URL and placeholder tokens", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  process.env.FX1_ENGINE_URL = "http://engine.example.test:8765"
  let fetchCalled = false
  global.fetch = async () => {
    fetchCalled = true
    return new Response()
  }

  const invalidUrl = await GET(createRequest(await adminCookie()))
  const invalidUrlBody = await invalidUrl.json()
  assert.equal(invalidUrl.status, 503)
  assert.equal(invalidUrlBody.code, "engine_url_invalid")
  assert.equal(fetchCalled, false)

  delete process.env.FX1_ENGINE_URL
  process.env.FX1_LOCAL_API_TOKEN = "replace-with-a-random-local-token"
  const placeholder = await GET(createRequest(await adminCookie()))
  const placeholderBody = await placeholder.json()
  assert.equal(placeholder.status, 503)
  assert.equal(placeholderBody.code, "engine_token_invalid")
  assert.equal(fetchCalled, false)
})

test("engine status explains that Vercel cannot host the loopback engine", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  process.env.VERCEL = "1"
  let fetchCalled = false
  global.fetch = async () => {
    fetchCalled = true
    return new Response()
  }

  const response = await GET(createRequest(await adminCookie()))
  const body = await response.json()

  assert.equal(response.status, 503)
  assert.equal(body.code, "external_runtime_required")
  assert.match(body.detail, /cannot run inside the Vercel runtime/)
  assert.equal(fetchCalled, false)
})

test("engine status supports an explicitly allowlisted HTTPS runtime", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  process.env.FX1_ENGINE_URL = "https://engine.example.test"
  process.env.FX1_ENGINE_TRUSTED_ORIGINS = "https://other.example.test, https://engine.example.test"
  const fetchCalls: string[] = []
  global.fetch = async (input: RequestInfo | URL) => {
    fetchCalls.push(String(input))
    return Response.json({ status: "ready", version: "2.1.0" })
  }

  const response = await GET(createRequest(await adminCookie()))

  assert.equal(response.status, 200)
  assert.equal(response.headers.get("x-fx1-engine-runtime"), "external")
  assert.deepEqual(fetchCalls, ["https://engine.example.test/api/v1/health"])
})

test("engine status never sends the token to an HTTPS origin outside the allowlist", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  process.env.FX1_ENGINE_URL = "https://attacker.example.test"
  delete process.env.FX1_ENGINE_TRUSTED_ORIGINS
  let fetchCalled = false
  global.fetch = async () => {
    fetchCalled = true
    return new Response()
  }

  const response = await GET(createRequest(await adminCookie()))
  const body = await response.json()

  assert.equal(response.status, 503)
  assert.equal(body.code, "engine_url_invalid")
  assert.match(body.detail, /FX1_ENGINE_TRUSTED_ORIGINS/)
  assert.equal(fetchCalled, false)
  assert.equal(JSON.stringify(body).includes("local-test-token"), false)
})

test("engine status rejects an HTTPS origin that is not in the configured allowlist", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  process.env.FX1_ENGINE_URL = "https://engine.example.test"
  process.env.FX1_ENGINE_TRUSTED_ORIGINS = "https://other.example.test"
  let fetchCalled = false
  global.fetch = async () => {
    fetchCalled = true
    return new Response()
  }

  const response = await GET(createRequest(await adminCookie()))
  const body = await response.json()

  assert.equal(response.status, 503)
  assert.equal(body.code, "engine_url_invalid")
  assert.match(body.detail, /FX1_ENGINE_TRUSTED_ORIGINS/)
  assert.equal(fetchCalled, false)
})

test("engine status ignores malformed or over-broad allowlist entries", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  process.env.FX1_ENGINE_URL = "https://engine.example.test"
  process.env.FX1_ENGINE_TRUSTED_ORIGINS = "https://engine.example.test/path, https://user:pass@engine.example.test, https://engine.example.test?x=1, *"
  let fetchCalled = false
  global.fetch = async () => {
    fetchCalled = true
    return new Response()
  }

  const response = await GET(createRequest(await adminCookie()))
  const body = await response.json()

  assert.equal(response.status, 503)
  assert.equal(body.code, "engine_url_invalid")
  assert.equal(fetchCalled, false)
})

test("engine status distinguishes rejection and unreachable outcomes", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  global.fetch = async () => new Response(JSON.stringify({ detail: "unauthorized" }), { status: 401 })

  const rejected = await GET(createRequest(await adminCookie()))
  const rejectedBody = await rejected.json()
  assert.equal(rejected.status, 502)
  assert.equal(rejectedBody.code, "engine_auth_rejected")

  let attempts = 0
  global.fetch = async () => {
    attempts += 1
    throw new TypeError("connection refused")
  }
  const unreachable = await GET(createRequest(await adminCookie()))
  const unreachableBody = await unreachable.json()
  assert.equal(unreachable.status, 503)
  assert.equal(unreachableBody.code, "engine_unreachable")
  assert.equal(unreachableBody.detail, "Local engine is unavailable after two connection attempts.")
  assert.equal(attempts, 2)
  assert.equal(JSON.stringify(unreachableBody).includes("local-test-token"), false)
})
