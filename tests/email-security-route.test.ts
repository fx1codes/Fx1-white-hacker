import assert from "node:assert/strict"
import test from "node:test"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { createAdminSession } from "../lib/admin-session.ts"

import { GET, POST } from "../app/api/email-security/[...path]/route.ts"

type RouteContext = {
  params: Promise<{ path: string[] }>
}

const ORIGINAL_TOKEN = process.env.FX1_LOCAL_API_TOKEN
const ORIGINAL_SESSION_SECRET = process.env.FX1_SESSION_SECRET
const ORIGINAL_ADMIN_EMAIL = process.env.FX1_ADMIN_EMAIL
const ORIGINAL_FETCH = global.fetch
const TEST_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
const TEST_ADMIN_EMAIL = "fx1faucet@gmail.com"

async function adminCookie() {
  process.env.FX1_SESSION_SECRET = TEST_SESSION_SECRET
  process.env.FX1_ADMIN_EMAIL = TEST_ADMIN_EMAIL
  return `fx1_admin_session=${await createAdminSession(TEST_ADMIN_EMAIL)}`
}

function createRequest(method: string, url: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers ?? {})
  return new NextRequest(url, {
    method,
    headers,
    body: init.body,
  })
}

function routeContext(path: string[]) {
  return { params: Promise.resolve({ path }) } satisfies RouteContext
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

test("GET /history rejects cross-origin requests", async () => {
  const request = createRequest("GET", "http://localhost:3000/api/email-security/history", {
    headers: { origin: "https://evil.example" },
  })

  const response = await GET(request, routeContext(["history"]))

  assert.equal(response.status, 403)
  assert.deepEqual(await response.json(), { detail: "Same-origin requests only." })
})

test("same-origin requests without an admin session are rejected", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"
  let fetchCalled = false
  global.fetch = async () => {
    fetchCalled = true
    return new Response()
  }

  const request = createRequest("GET", "http://localhost:3000/api/email-security/history", {
    headers: { origin: "http://localhost:3000" },
  })

  const response = await GET(request, routeContext(["history"]))

  assert.equal(response.status, 401)
  assert.equal(fetchCalled, false)
  assert.equal(response.headers.get("cache-control"), "no-store")
})

test("GET /history forwards a valid same-origin request to the engine", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"

  const fetchCalls: Array<{ input: string; init?: RequestInit }> = []
  global.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    fetchCalls.push({ input: String(input), init })
    return new Response(JSON.stringify({ records: [] }), {
      status: 200,
      headers: { "content-type": "application/json" },
    })
  }

  const request = createRequest("GET", "http://localhost:3000/api/email-security/history", {
    headers: {
      origin: "http://localhost:3000",
      cookie: await adminCookie(),
    },
  })

  const response = await GET(request, routeContext(["history"]))

  assert.equal(response.status, 200)
  assert.equal(fetchCalls.length, 1)
  assert.match(fetchCalls[0].input, /\/api\/v1\/email-security\/history$/)
  const authorization = (fetchCalls[0].init?.headers as Record<string, string>)?.Authorization
  assert.equal(typeof authorization, "string")
  assert.match(authorization, /^Bearer\s+/)
  assert.deepEqual(await response.json(), { records: [] })
})

test("POST rejects non-JSON request bodies", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"

  const request = createRequest("POST", "http://localhost:3000/api/email-security/simulations", {
    headers: {
      origin: "http://localhost:3000",
      "content-type": "text/plain",
      cookie: await adminCookie(),
    },
    body: "not-json",
  })

  const response = await POST(request, routeContext(["simulations"]))

  assert.equal(response.status, 415)
  assert.deepEqual(await response.json(), { detail: "JSON content is required." })
})

test("GET rejects unknown paths", async () => {
  process.env.FX1_LOCAL_API_TOKEN = "local-test-token"

  const request = createRequest("GET", "http://localhost:3000/api/email-security/unknown", {
    headers: {
      origin: "http://localhost:3000",
      cookie: await adminCookie(),
    },
  })

  const response = await GET(request, routeContext(["unknown"]))

  assert.equal(response.status, 404)
  assert.deepEqual(await response.json(), { detail: "Email security route not found." })
})
