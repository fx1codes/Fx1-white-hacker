import assert from "node:assert/strict"
import test from "node:test"
import { NextRequest } from "next/server.js"

import { GET, POST } from "../app/api/email-security/[...path]/route.ts"

type RouteContext = {
  params: Promise<{ path: string[] }>
}

const ORIGINAL_TOKEN = process.env.FX1_LOCAL_API_TOKEN
const ORIGINAL_FETCH = global.fetch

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
    headers: { origin: "http://localhost:3000" },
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
    headers: { origin: "http://localhost:3000" },
  })

  const response = await GET(request, routeContext(["unknown"]))

  assert.equal(response.status, 404)
  assert.deepEqual(await response.json(), { detail: "Email security route not found." })
})
