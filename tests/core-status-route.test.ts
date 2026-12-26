import assert from "node:assert/strict"
import test from "node:test"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { createAdminSession } from "../lib/admin-session.ts"
import { GET } from "../app/api/core/status/route.ts"

const ORIGINAL_ENGINE_URL = process.env.FX1_CORE_ENGINE_URL
const ORIGINAL_CORE_TOKEN = process.env.FX1_CORE_TOKEN
const ORIGINAL_SESSION_SECRET = process.env.FX1_SESSION_SECRET
const ORIGINAL_ADMIN_EMAIL = process.env.FX1_ADMIN_EMAIL
const TEST_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
const TEST_ADMIN_EMAIL = "fx1faucet@gmail.com"

function createRequest(cookie?: string, origin = "http://localhost:3000") {
  const headers = new Headers({ origin })
  if (cookie) headers.set("cookie", cookie)
  return new NextRequest("http://localhost:3000/api/core/status", { headers })
}

async function adminCookie() {
  process.env.FX1_SESSION_SECRET = TEST_SESSION_SECRET
  process.env.FX1_ADMIN_EMAIL = TEST_ADMIN_EMAIL
  return `fx1_admin_session=${await createAdminSession(TEST_ADMIN_EMAIL)}`
}

test.afterEach(() => {
  if (ORIGINAL_ENGINE_URL === undefined) delete process.env.FX1_CORE_ENGINE_URL
  else process.env.FX1_CORE_ENGINE_URL = ORIGINAL_ENGINE_URL
  if (ORIGINAL_CORE_TOKEN === undefined) delete process.env.FX1_CORE_TOKEN
  else process.env.FX1_CORE_TOKEN = ORIGINAL_CORE_TOKEN
  if (ORIGINAL_SESSION_SECRET === undefined) delete process.env.FX1_SESSION_SECRET
  else process.env.FX1_SESSION_SECRET = ORIGINAL_SESSION_SECRET
  if (ORIGINAL_ADMIN_EMAIL === undefined) delete process.env.FX1_ADMIN_EMAIL
  else process.env.FX1_ADMIN_EMAIL = ORIGINAL_ADMIN_EMAIL
})

test("GET /api/core/status rejects cross-origin requests before authentication", async () => {
  const response = await GET(createRequest(undefined, "https://attacker.example"))

  assert.equal(response.status, 403)
  assert.equal(response.headers.get("cache-control"), "no-store")
  assert.deepEqual(await response.json(), { error: "Same-origin requests only." })
})

test("GET /api/core/status still requires administrator authentication", async () => {
  const response = await GET(createRequest())

  assert.equal(response.status, 401)
  assert.equal(response.headers.get("cache-control"), "no-store")
  assert.deepEqual(await response.json(), { error: "Administrator authentication required." })
})

test("GET /api/core/status reports a disconnected bridge when loopback settings are absent", async () => {
  delete process.env.FX1_CORE_ENGINE_URL
  delete process.env.FX1_CORE_TOKEN

  const response = await GET(createRequest(await adminCookie()))
  const body = await response.json()

  assert.equal(response.status, 503)
  assert.equal(response.headers.get("cache-control"), "no-store")
  assert.equal(body.state, "disconnected")
})

test("GET /api/core/status rejects a non-loopback bridge URL without contacting it", async () => {
  process.env.FX1_CORE_ENGINE_URL = "http://192.0.2.10:8790"
  process.env.FX1_CORE_TOKEN = "core-test-token-that-is-long-enough"
  const originalFetch = global.fetch
  let fetchCalled = false
  global.fetch = async () => {
    fetchCalled = true
    return new Response()
  }
  try {
    const response = await GET(createRequest(await adminCookie()))
    const body = await response.json()
    assert.equal(response.status, 500)
    assert.equal(body.state, "disconnected")
    assert.equal(fetchCalled, false)
  } finally {
    global.fetch = originalFetch
  }
})
