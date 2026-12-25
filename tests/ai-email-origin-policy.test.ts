import test from "node:test"
import assert from "node:assert/strict"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import { ADMIN_COOKIE, createAdminSession } from "../lib/admin-session.ts"
import { GET as getAiChat, POST as postAiChat } from "../app/api/ai/chat/route.ts"
import { POST as postEmailIntelligence } from "../app/api/email-intelligence/route.ts"

const CANONICAL = "https://fx1-white-hacker.vercel.app"
const APPROVED = "https://owner.fx1.example"
const ATTACKER = "https://attacker.example"
const ADMIN_EMAIL = "owner@fx1.example"
const INTERNAL_AI_CHAT_URL = "http://localhost:3000/api/ai/chat"
const INTERNAL_EMAIL_INTELLIGENCE_URL = "http://localhost:3000/api/email-intelligence"
const REJECTED = { error: "Request origin rejected." }
const VALID_AI_CHAT_BODY = JSON.stringify({ provider: "openai", messages: [{ role: "user", content: "hello" }] })

process.env.FX1_SESSION_SECRET = "test-session-secret-that-is-at-least-32-characters"
process.env.FX1_ADMIN_EMAIL = ADMIN_EMAIL

const ORIGIN_ENV_KEYS = [
  "NODE_ENV",
  "FX1_APP_ORIGIN",
  "FX1_APPROVED_ORIGINS",
  "VERCEL_PROJECT_PRODUCTION_URL",
  "VERCEL_BRANCH_URL",
  "VERCEL_URL",
] as const

type OriginEnvKey = (typeof ORIGIN_ENV_KEYS)[number]

async function withOriginEnv(overrides: Partial<Record<OriginEnvKey, string | undefined>>, run: () => Promise<void>) {
  const previous = new Map<OriginEnvKey, string | undefined>()
  for (const key of ORIGIN_ENV_KEYS) {
    previous.set(key, process.env[key])
    const value = overrides[key]
    if (value === undefined) Reflect.deleteProperty(process.env, key)
    else Reflect.set(process.env, key, value)
  }
  try {
    await run()
  } finally {
    for (const key of ORIGIN_ENV_KEYS) {
      const value = previous.get(key)
      if (value === undefined) Reflect.deleteProperty(process.env, key)
      else Reflect.set(process.env, key, value)
    }
  }
}

const EXPLICIT_PRODUCTION_ENV: Partial<Record<OriginEnvKey, string | undefined>> = {
  NODE_ENV: "production",
  FX1_APP_ORIGIN: CANONICAL,
  FX1_APPROVED_ORIGINS: APPROVED,
  VERCEL_PROJECT_PRODUCTION_URL: undefined,
  VERCEL_BRANCH_URL: undefined,
  VERCEL_URL: undefined,
}

const PLATFORM_PRODUCTION_ENV: Partial<Record<OriginEnvKey, string | undefined>> = {
  NODE_ENV: "production",
  FX1_APP_ORIGIN: undefined,
  FX1_APPROVED_ORIGINS: undefined,
  VERCEL_PROJECT_PRODUCTION_URL: "fx1-white-hacker.vercel.app",
  VERCEL_BRANCH_URL: undefined,
  VERCEL_URL: undefined,
}

async function adminCookie(): Promise<string> {
  return `${ADMIN_COOKIE}=${await createAdminSession(ADMIN_EMAIL)}`
}

function aiChatGet(headers: Record<string, string> = {}) {
  return new NextRequest(INTERNAL_AI_CHAT_URL, { method: "GET", headers })
}

function aiChatPost(headers: Record<string, string> = {}, body = VALID_AI_CHAT_BODY) {
  return new NextRequest(INTERNAL_AI_CHAT_URL, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body,
  })
}

function emailIntelligencePost(headers: Record<string, string> = {}, body = JSON.stringify({ email: "analyst@example.test" })) {
  return new NextRequest(INTERNAL_EMAIL_INTELLIGENCE_URL, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body,
  })
}

test("production AI chat GET enforces the trusted origin policy without weakening administrator authentication", async () => {
  await withOriginEnv(PLATFORM_PRODUCTION_ENV, async () => {
    const cookie = await adminCookie()

    const trusted = await getAiChat(aiChatGet({ origin: CANONICAL, cookie }))
    assert.equal(trusted.status, 200)
    const body = await trusted.json() as { providers: string[] }
    assert.ok(body.providers.includes("openai"))

    const unauthenticated = await getAiChat(aiChatGet({ origin: CANONICAL }))
    assert.equal(unauthenticated.status, 401)
    assert.deepEqual(await unauthenticated.json(), { error: "Administrator authentication required." })

    const attacker = await getAiChat(aiChatGet({ origin: ATTACKER, cookie }))
    assert.equal(attacker.status, 403)
    assert.deepEqual(await attacker.json(), REJECTED)

    const attackerWithFetchSite = await getAiChat(aiChatGet({ origin: ATTACKER, cookie, "sec-fetch-site": "same-origin" }))
    assert.equal(attackerWithFetchSite.status, 403)

    const missing = await getAiChat(aiChatGet({ cookie }))
    assert.equal(missing.status, 403)
    assert.deepEqual(await missing.json(), REJECTED)

    const sameOriginFetch = await getAiChat(aiChatGet({ cookie, "sec-fetch-site": "same-origin" }))
    assert.equal(sameOriginFetch.status, 200)

    const spoofed = await getAiChat(aiChatGet({
      origin: ATTACKER,
      cookie,
      host: "fx1-white-hacker.vercel.app",
      "x-forwarded-host": "fx1-white-hacker.vercel.app",
      "x-forwarded-proto": "https",
      "sec-fetch-site": "same-origin",
    }))
    assert.equal(spoofed.status, 403)
    assert.deepEqual(await spoofed.json(), REJECTED)
  })
})

test("production AI chat POST rejects untrusted, missing, null and spoofed origins before any provider call", async () => {
  const originalFetch = globalThis.fetch
  let fetchCalls = 0
  globalThis.fetch = async () => {
    fetchCalls += 1
    throw new Error("AI chat route must reject the request before contacting a provider.")
  }
  try {
    await withOriginEnv(PLATFORM_PRODUCTION_ENV, async () => {
      const cookie = await adminCookie()
      const rejectedCases: Array<[string, Record<string, string>]> = [
        [ATTACKER, { origin: ATTACKER, cookie }],
        [APPROVED, { origin: APPROVED, cookie }],
        ["missing origin", { cookie, "sec-fetch-site": "same-origin" }],
        ["null origin", { origin: "null", cookie }],
        ["spoofed forwarding headers", {
          origin: ATTACKER,
          cookie,
          host: "fx1-white-hacker.vercel.app",
          "x-forwarded-host": "fx1-white-hacker.vercel.app",
          "x-forwarded-proto": "https",
          "sec-fetch-site": "same-origin",
        }],
      ]

      for (const [label, headers] of rejectedCases) {
        const response = await postAiChat(aiChatPost(headers))
        assert.equal(response.status, 403, label)
        assert.deepEqual(await response.json(), REJECTED, label)
        assert.equal(response.headers.get("cache-control"), "no-store", label)
      }
      assert.equal(fetchCalls, 0)
    })
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("production AI chat POST accepts the canonical origin, keeps session authentication and continues request validation", async () => {
  await withOriginEnv(PLATFORM_PRODUCTION_ENV, async () => {
    const cookie = await adminCookie()

    const unauthenticated = await postAiChat(aiChatPost({ origin: CANONICAL }))
    assert.equal(unauthenticated.status, 401)
    assert.deepEqual(await unauthenticated.json(), { error: "Administrator authentication required." })

    const invalidMessages = await postAiChat(aiChatPost({ origin: CANONICAL, cookie }, JSON.stringify({ provider: "openai", messages: [] })))
    assert.equal(invalidMessages.status, 400)
    assert.match(String((await invalidMessages.json() as { error: string }).error), /Messages must contain/)

    const malformedBody = await postAiChat(aiChatPost({ origin: CANONICAL, cookie }, "{"))
    assert.equal(malformedBody.status, 400)
    assert.deepEqual(await malformedBody.json(), { error: "Request body must be valid JSON." })
  })

  await withOriginEnv(EXPLICIT_PRODUCTION_ENV, async () => {
    const cookie = await adminCookie()
    const approved = await postAiChat(aiChatPost({ origin: APPROVED, cookie }, JSON.stringify({ provider: "openai", messages: [] })))
    assert.equal(approved.status, 400)
    assert.match(String((await approved.json() as { error: string }).error), /Messages must contain/)
  })
})

test("production email intelligence POST rejects untrusted, missing, null and spoofed origins with a valid administrator session", async () => {
  const originalFetch = globalThis.fetch
  let fetchCalls = 0
  globalThis.fetch = async () => {
    fetchCalls += 1
    throw new Error("Email intelligence route must reject the request before any external lookup.")
  }
  try {
    await withOriginEnv(PLATFORM_PRODUCTION_ENV, async () => {
      const cookie = await adminCookie()
      const rejectedCases: Array<[string, Record<string, string>]> = [
        [ATTACKER, { origin: ATTACKER, cookie }],
        [APPROVED, { origin: APPROVED, cookie }],
        ["missing origin", { cookie, "sec-fetch-site": "same-origin" }],
        ["null origin", { origin: "null", cookie }],
        ["spoofed forwarding headers", {
          origin: ATTACKER,
          cookie,
          host: "fx1-white-hacker.vercel.app",
          "x-forwarded-host": "fx1-white-hacker.vercel.app",
          "x-forwarded-proto": "https",
        }],
      ]

      for (const [label, headers] of rejectedCases) {
        const response = await postEmailIntelligence(emailIntelligencePost(headers))
        assert.equal(response.status, 403, label)
        assert.deepEqual(await response.json(), REJECTED, label)
        assert.equal(response.headers.get("cache-control"), "no-store", label)
      }
      assert.equal(fetchCalls, 0)
    })
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("production email intelligence POST accepts the canonical origin, keeps session authentication and input validation", async () => {
  await withOriginEnv(PLATFORM_PRODUCTION_ENV, async () => {
    const cookie = await adminCookie()

    const unauthenticated = await postEmailIntelligence(emailIntelligencePost({ origin: CANONICAL }))
    assert.equal(unauthenticated.status, 401)
    assert.deepEqual(await unauthenticated.json(), { error: "Administrator authentication required." })

    const malformedJson = await postEmailIntelligence(emailIntelligencePost({ origin: CANONICAL, cookie }, "{"))
    assert.equal(malformedJson.status, 400)
    assert.deepEqual(await malformedJson.json(), { error: "Provide a valid JSON request." })
    assert.equal(malformedJson.headers.get("cache-control"), "no-store")

    const invalidEmail = await postEmailIntelligence(emailIntelligencePost({ origin: CANONICAL, cookie }, JSON.stringify({ email: "not-an-email" })))
    assert.equal(invalidEmail.status, 400)
    assert.match(String((await invalidEmail.json() as { error: string }).error), /valid email address/)
  })

  await withOriginEnv(EXPLICIT_PRODUCTION_ENV, async () => {
    const cookie = await adminCookie()
    const approved = await postEmailIntelligence(emailIntelligencePost({ origin: APPROVED, cookie }, "{"))
    assert.equal(approved.status, 400)
    assert.deepEqual(await approved.json(), { error: "Provide a valid JSON request." })
  })
})
