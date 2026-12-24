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
