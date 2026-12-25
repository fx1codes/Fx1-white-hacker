import test from "node:test"
import assert from "node:assert/strict"
import { NextRequest } from "next/server.js"
import {
  isTrustedRequestOrigin,
  parseOriginHeader,
  trustedOriginConfig,
} from "../lib/request-origin.ts"

const CANONICAL = "https://fx1-white-hacker.vercel.app"
const DEPLOYMENT = "https://fx1-white-hacker-dq10itcj1-fx1faucet-gmailcoms-projects.vercel.app"
const BRANCH = "https://fx1-white-hacker-git-main-fx1faucet-gmailcoms-projects.vercel.app"
const ORIGIN_ENV_KEYS = [
  "NODE_ENV",
  "FX1_APP_ORIGIN",
  "FX1_APPROVED_ORIGINS",
  "VERCEL_PROJECT_PRODUCTION_URL",
  "VERCEL_BRANCH_URL",
  "VERCEL_URL",
] as const

function request(method: string, origin: string | null, options: { url?: string; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { ...(options.headers ?? {}) }
  if (origin !== null) headers.origin = origin
  return new NextRequest(options.url ?? `${CANONICAL}/api/admin/login`, { method, headers })
}

function withEnv(overrides: Partial<Record<(typeof ORIGIN_ENV_KEYS)[number], string | undefined>>, run: () => void) {
  const previous = new Map<string, string | undefined>()
  for (const key of ORIGIN_ENV_KEYS) {
    previous.set(key, process.env[key])
    const value = overrides[key]
    if (value === undefined) Reflect.deleteProperty(process.env, key)
    else Reflect.set(process.env, key, value)
  }
  try {
    run()
  } finally {
    for (const key of ORIGIN_ENV_KEYS) {
      const value = previous.get(key)
      if (value === undefined) Reflect.deleteProperty(process.env, key)
      else Reflect.set(process.env, key, value)
    }
  }
}

test("trusted origin configuration accepts only well-formed HTTPS origins in production", () => {
  const config = trustedOriginConfig({
    NODE_ENV: "production",
    FX1_APP_ORIGIN: CANONICAL,
    FX1_APPROVED_ORIGINS: "https://owner.fx1.example, http://insecure.example, https://*.fx1.example, https://path.example/evil, https://user:pass@creds.example, null",
    VERCEL_PROJECT_PRODUCTION_URL: "fx1-white-hacker.vercel.app",
    VERCEL_BRANCH_URL: "fx1-white-hacker-git-main-fx1faucet-gmailcoms-projects.vercel.app",
    VERCEL_URL: "fx1-white-hacker-dq10itcj1-fx1faucet-gmailcoms-projects.vercel.app",
  })

  assert.equal(config.canonical, CANONICAL)
  assert.deepEqual(config.approved, ["https://owner.fx1.example"])
  assert.deepEqual(config.platform, [CANONICAL, BRANCH, DEPLOYMENT])
  assert.deepEqual(config.trusted, [CANONICAL, "https://owner.fx1.example", BRANCH, DEPLOYMENT])
  for (const rejected of [
    "http://insecure.example",
    "https://*.fx1.example",
    "https://path.example",
    "https://creds.example",
    "null",
  ]) {
    assert.equal(config.trusted.includes(rejected), false, rejected)
  }
})

test("trusted origin configuration falls back to the Vercel production domain and rejects malformed platform values", () => {
  const config = trustedOriginConfig({
    NODE_ENV: "production",
    VERCEL_PROJECT_PRODUCTION_URL: "fx1-white-hacker.vercel.app",
    VERCEL_URL: "evil.example/path",
    VERCEL_BRANCH_URL: "*.vercel.app",
  })
  assert.equal(config.canonical, CANONICAL)
  assert.deepEqual(config.platform, [CANONICAL])
  assert.deepEqual(config.trusted, [CANONICAL])
})

test("origin header parsing rejects null, wildcard, credentials, paths and non-HTTP schemes", () => {
  assert.equal(parseOriginHeader(CANONICAL), CANONICAL)
  assert.equal(parseOriginHeader("HTTPS://FX1-WHITE-HACKER.VERCEL.APP"), CANONICAL)
  assert.equal(parseOriginHeader(`${CANONICAL}/`), CANONICAL)
  for (const invalid of [
    null,
    "",
    "null",
    "NULL",
    "*",
    "https://*.fx1.example",
    "https://user:pass@fx1-white-hacker.vercel.app",
    `${CANONICAL}/path`,
    `${CANONICAL}?query=1`,
    "file:///tmp",
    "not a url",
  ]) {
    assert.equal(parseOriginHeader(invalid), null, String(invalid))
  }
})

test("production allows canonical, approved and platform origins and rejects everything else", () => {
  withEnv({
    NODE_ENV: "production",
    FX1_APP_ORIGIN: CANONICAL,
    FX1_APPROVED_ORIGINS: "https://owner.fx1.example",
    VERCEL_PROJECT_PRODUCTION_URL: "fx1-white-hacker.vercel.app",
    VERCEL_URL: "fx1-white-hacker-dq10itcj1-fx1faucet-gmailcoms-projects.vercel.app",
  }, () => {
    assert.equal(isTrustedRequestOrigin(request("POST", CANONICAL, { url: "http://localhost:3000/api/admin/login" })), true)
    assert.equal(isTrustedRequestOrigin(request("POST", "https://owner.fx1.example", { url: "http://localhost:3000/api/admin/login" })), true)
    assert.equal(isTrustedRequestOrigin(request("POST", DEPLOYMENT, { url: "http://localhost:3000/api/admin/login" })), true)

    for (const hostile of [
      "https://attacker.example",
      "http://fx1-white-hacker.vercel.app",
      "https://fx1-white-hacker.vercel.app.attacker.example",
      "https://attacker-fx1-white-hacker.vercel.app",
      "https://fx1-white-hacker.vercel.app:444",
      "https://fx1-white-hacker.vercel.app.evil.test",
    ]) {
      assert.equal(
        isTrustedRequestOrigin(request("POST", hostile, { url: `${CANONICAL}/api/admin/login` })),
        false,
        hostile,
      )
    }
  })
})

test("forwarded host and protocol headers cannot authorize an attacker origin", () => {
  withEnv({
    NODE_ENV: "production",
    FX1_APP_ORIGIN: CANONICAL,
    VERCEL_PROJECT_PRODUCTION_URL: "fx1-white-hacker.vercel.app",
  }, () => {
    const spoofed = request("POST", "https://attacker.example", {
      url: `${CANONICAL}/api/admin/login`,
      headers: {
        host: "fx1-white-hacker.vercel.app",
        "x-forwarded-host": "fx1-white-hacker.vercel.app",
        "x-forwarded-proto": "https",
        "sec-fetch-site": "same-origin",
      },
    })
    assert.equal(isTrustedRequestOrigin(spoofed), false)

    const spoofedHost = request("POST", "https://attacker.example", {
      url: "https://attacker.example/api/admin/login",
      headers: { "x-forwarded-host": "fx1-white-hacker.vercel.app", "x-forwarded-proto": "https" },
    })
    assert.equal(isTrustedRequestOrigin(spoofedHost), false)

    const canonicalWithSpoofedHost = request("POST", CANONICAL, {
      url: "https://attacker.example/api/admin/login",
      headers: { "x-forwarded-host": "attacker.example", "x-forwarded-proto": "http" },
    })
    assert.equal(isTrustedRequestOrigin(canonicalWithSpoofedHost), true)
  })
})

test("missing and null origins are rejected for mutations even with same-origin fetch metadata", () => {
  withEnv({
    NODE_ENV: "production",
    FX1_APP_ORIGIN: CANONICAL,
    VERCEL_PROJECT_PRODUCTION_URL: "fx1-white-hacker.vercel.app",
  }, () => {
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      assert.equal(isTrustedRequestOrigin(request(method, null, { headers: { "sec-fetch-site": "same-origin" } })), false, `${method} missing origin`)
      assert.equal(isTrustedRequestOrigin(request(method, "null", { headers: { "sec-fetch-site": "same-origin" } })), false, `${method} null origin`)
    }
    assert.equal(isTrustedRequestOrigin(request("GET", null, { headers: { "sec-fetch-site": "same-origin" } })), true)
    assert.equal(isTrustedRequestOrigin(request("GET", null, { headers: { "sec-fetch-site": "cross-site" } })), false)
    assert.equal(isTrustedRequestOrigin(request("GET", "null", { headers: { "sec-fetch-site": "same-origin" } })), false)
  })
})

test("non-production keeps exact same-origin matching for local development and tests", () => {
  withEnv({ NODE_ENV: "test" }, () => {
    assert.equal(isTrustedRequestOrigin(request("POST", "https://fx1.example", { url: "https://fx1.example/api/admin/login" })), true)
    assert.equal(isTrustedRequestOrigin(request("POST", "https://attacker.example", { url: "https://fx1.example/api/admin/login" })), false)
    assert.equal(isTrustedRequestOrigin(request("POST", "http://localhost:3000", { url: "http://localhost:3000/api/admin/login" })), true)
  })
})

test("production fails closed when no trusted origin is configured", () => {
  withEnv({ NODE_ENV: "production" }, () => {
    assert.equal(isTrustedRequestOrigin(request("POST", CANONICAL, { url: `${CANONICAL}/api/admin/login` })), false)
  })
})
