import assert from "node:assert/strict"
import test from "node:test"
import { NextRequest } from "next/server.js"
import "./support/auth-test-database.ts"
import {
  CSP_HEADER,
  CSP_NONCE_HEADER,
  buildContentSecurityPolicy,
  createCspNonce,
} from "../lib/content-security-policy.ts"
import { proxy } from "../proxy.ts"

function extractNonce(response: Response): string {
  const policy = response.headers.get("content-security-policy") ?? ""
  const match = /'nonce-([A-Za-z0-9+/=_-]+)'/.exec(policy)
  assert.ok(match, `missing nonce in CSP: ${policy}`)
  return match[1]
}

function directive(policy: string, name: string): string {
  const found = policy.split(";").map((entry) => entry.trim()).find((entry) => entry === name || entry.startsWith(`${name} `))
  assert.ok(found, `missing ${name} directive in: ${policy}`)
  return found
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

test("nonces are unique per request and accepted by the policy builder", () => {
  const first = createCspNonce()
  const second = createCspNonce()
  assert.notEqual(first, second)
  const policy = buildContentSecurityPolicy(first, { development: false })
  assert.match(policy, new RegExp(`'nonce-${escapeRegExp(first)}'`))
  assert.throws(() => buildContentSecurityPolicy("short", { development: false }))
  assert.throws(() => buildContentSecurityPolicy("bad nonce with spaces", { development: false }))
})

test("production policy is enforcing, nonce-based and free of unsafe-inline", () => {
  const nonce = createCspNonce()
  const policy = buildContentSecurityPolicy(nonce, { development: false })
  const scriptSrc = directive(policy, "script-src")
  const styleSrc = directive(policy, "style-src")

  assert.match(scriptSrc, new RegExp(`'nonce-${escapeRegExp(nonce)}'`))
  assert.match(scriptSrc, /'strict-dynamic'/)
  assert.equal(scriptSrc.includes("'unsafe-inline'"), false)
  assert.equal(scriptSrc.includes("'unsafe-eval'"), false)
  assert.match(styleSrc, new RegExp(`'nonce-${escapeRegExp(nonce)}'`))
  assert.equal(styleSrc.includes("'unsafe-inline'"), false)
  assert.equal(policy.includes("unsafe-inline"), false)
  assert.match(directive(policy, "object-src"), /'none'/)
  assert.match(directive(policy, "base-uri"), /'self'/)
  assert.match(directive(policy, "form-action"), /'self'/)
  assert.match(directive(policy, "frame-ancestors"), /'self'/)
  assert.match(directive(policy, "upgrade-insecure-requests"), /^upgrade-insecure-requests$/)
})

test("development policy keeps React's unsafe-eval allowance only in development", () => {
  const nonce = createCspNonce()
  const policy = buildContentSecurityPolicy(nonce, { development: true })
  assert.match(directive(policy, "script-src"), /'unsafe-eval'/)
  assert.match(directive(policy, "style-src"), /'unsafe-inline'/)
  assert.equal(directive(policy, "script-src").includes("'unsafe-inline'"), false)
})

test("the proxy attaches a fresh enforcing CSP and nonce to page requests", async () => {
  const previousNodeEnv = process.env.NODE_ENV
  Reflect.set(process.env, "NODE_ENV", "production")
  try {
    const first = await proxy(new NextRequest("https://white-hacker.example.test/admin-login"))
    const second = await proxy(new NextRequest("https://white-hacker.example.test/companion"))

    for (const response of [first, second]) {
      const policy = response.headers.get(CSP_HEADER)
      assert.ok(policy)
      assert.equal(response.headers.get("content-security-policy-report-only"), null)
      assert.equal(policy.includes("unsafe-inline"), false)
      const nonce = extractNonce(response)
      assert.equal(response.headers.get(`x-middleware-request-${CSP_NONCE_HEADER}`), nonce)
      assert.equal(response.headers.get(`x-middleware-request-${CSP_HEADER}`), policy)
    }

    assert.notEqual(extractNonce(first), extractNonce(second))
  } finally {
    if (previousNodeEnv === undefined) Reflect.deleteProperty(process.env, "NODE_ENV")
    else Reflect.set(process.env, "NODE_ENV", previousNodeEnv)
  }
})

test("the admin redirect stays intact and carries the CSP header", async () => {
  const response = await proxy(new NextRequest("https://white-hacker.example.test/"))
  assert.equal(response.status, 307)
  assert.match(response.headers.get("location") ?? "", /\/admin-login\?next=%2F$/)
  const policy = response.headers.get(CSP_HEADER)
  assert.ok(policy)
  assert.ok(extractNonce(response))
})
