import assert from "node:assert/strict"
import test from "node:test"
import {
  fetchShadowcoreDashboardStatus,
  shadowcoreStatusCopy,
  startShadowcoreStatusPolling,
  type ShadowcoreDashboardStatus,
} from "../lib/shadowcore-dashboard.ts"

function apiResponse(
  state: string,
  status: number,
  extra: Record<string, unknown> = {},
): Response {
  return Response.json({ state, ...extra }, { status })
}

function mockStatusFetcher(response: Response): typeof fetch {
  return async () => response
}

test("dashboard status parser accepts a valid verified result", async () => {
  const checkedAt = new Date().toISOString()
  const result = await fetchShadowcoreDashboardStatus({
    fetcher: mockStatusFetcher(apiResponse("verified", 200, {
      serviceId: "white-hacker",
      status: "available",
      checkedAt,
    })),
  })

  assert.deepEqual(result, { state: "verified", checkedAt })
})

test("dashboard status parser preserves not-configured, authentication, and unavailable states", async () => {
  const cases: Array<[string, number, ShadowcoreDashboardStatus["state"]]> = [
    ["not_configured", 503, "not_configured"],
    ["authentication_failed", 502, "authentication_failed"],
    ["service_unavailable", 503, "service_unavailable"],
  ]

  for (const [state, status, expected] of cases) {
    const result = await fetchShadowcoreDashboardStatus({
      fetcher: mockStatusFetcher(apiResponse(state, status)),
    })
    assert.deepEqual(result, { state: expected })
  }
})

test("stale timestamps remain stale and an old verified timestamp is downgraded", async () => {
  const checkedAt = new Date(Date.now() - 91_000).toISOString()
  const stale = await fetchShadowcoreDashboardStatus({
    fetcher: mockStatusFetcher(apiResponse("stale", 200, { checkedAt })),
  })
  const oldVerified = await fetchShadowcoreDashboardStatus({
    fetcher: mockStatusFetcher(apiResponse("verified", 200, {
      serviceId: "white-hacker",
      status: "available",
      checkedAt,
    })),
  })

  assert.deepEqual(stale, { state: "stale", checkedAt })
  assert.deepEqual(oldVerified, { state: "stale", checkedAt })
})

test("dashboard fetch failures and malformed API responses produce error, never verified", async (t) => {
  await t.test("network failure", async () => {
    const result = await fetchShadowcoreDashboardStatus({
      fetcher: async () => { throw new TypeError("network failure") },
    })
    assert.deepEqual(result, { state: "error" })
  })

  await t.test("malformed response", async () => {
    const result = await fetchShadowcoreDashboardStatus({
      fetcher: async () => new Response("{invalid", { status: 200 }),
    })
    assert.deepEqual(result, { state: "error" })
  })

  await t.test("unknown state", async () => {
    const result = await fetchShadowcoreDashboardStatus({
      fetcher: mockStatusFetcher(apiResponse("healthy", 200)),
    })
    assert.deepEqual(result, { state: "error" })
  })
})

test("dashboard status copy accurately describes every displayed state", () => {
  assert.equal(shadowcoreStatusCopy.loading.label, "Checking")
  assert.match(shadowcoreStatusCopy.loading.detail, /Checking authenticated/)
  assert.equal(shadowcoreStatusCopy.not_configured.label, "Not configured")
  assert.equal(shadowcoreStatusCopy.authentication_failed.label, "Authentication failed")
  assert.equal(shadowcoreStatusCopy.service_unavailable.label, "Service unavailable")
  assert.equal(shadowcoreStatusCopy.verified.label, "Verified")
  assert.match(shadowcoreStatusCopy.verified.detail, /Authenticated SHADOWCORE service status/)
  assert.equal(shadowcoreStatusCopy.stale.label, "Stale")
  assert.equal(shadowcoreStatusCopy.error.label, "Status check error")
  assert.match(shadowcoreStatusCopy.error.detail, /could not retrieve the SHADOWCORE status endpoint/)
})

test("polling avoids overlapping requests and resumes after the active request finishes", async () => {
  let tick = () => {}
  let cancelCalled = false
  let resolveFirst: (status: ShadowcoreDashboardStatus) => void = () => {}
  let calls = 0
  let activeRequests = 0
  let maximumActiveRequests = 0
  const firstRequest = new Promise<ShadowcoreDashboardStatus>((resolve) => {
    resolveFirst = resolve
  })
  const statuses: ShadowcoreDashboardStatus[] = []

  const stop = startShadowcoreStatusPolling({
    load: async () => {
      calls += 1
      activeRequests += 1
      maximumActiveRequests = Math.max(maximumActiveRequests, activeRequests)
      try {
        return calls === 1 ? await firstRequest : { state: "service_unavailable" }
      } finally {
        activeRequests -= 1
      }
    },
    onStatus: (status) => statuses.push(status),
    intervalMs: 30_000,
    schedule: (callback, intervalMs) => {
      assert.equal(intervalMs, 30_000)
      tick = callback
      return () => { cancelCalled = true }
    },
  })

  tick()
  tick()
  assert.equal(calls, 1)

  resolveFirst({ state: "verified", checkedAt: new Date().toISOString() })
  await new Promise((resolve) => setTimeout(resolve, 0))
  tick()
  await new Promise((resolve) => setTimeout(resolve, 0))

  assert.equal(calls, 2)
  assert.equal(maximumActiveRequests, 1)
  assert.deepEqual(statuses.map((status) => status.state), ["verified", "service_unavailable"])
  stop()
  assert.equal(cancelCalled, true)
})

test("polling cleanup aborts its active request and suppresses late updates", async () => {
  let tick = () => {}
  let cancelCalled = false
  let resolveRequest: (status: ShadowcoreDashboardStatus) => void = () => {}
  let requestSignal: AbortSignal | undefined
  let calls = 0
  const statuses: ShadowcoreDashboardStatus[] = []
  const pendingRequest = new Promise<ShadowcoreDashboardStatus>((resolve) => {
    resolveRequest = resolve
  })

  const stop = startShadowcoreStatusPolling({
    load: (signal) => {
      calls += 1
      requestSignal = signal
      return pendingRequest
    },
    onStatus: (status) => statuses.push(status),
    schedule: (callback) => {
      tick = callback
      return () => { cancelCalled = true }
    },
  })

  assert.equal(calls, 1)
  stop()
  assert.equal(cancelCalled, true)
  assert.equal(requestSignal?.aborted, true)
  resolveRequest({ state: "verified", checkedAt: new Date().toISOString() })
  await new Promise((resolve) => setTimeout(resolve, 0))
  tick()

  assert.equal(calls, 1)
  assert.deepEqual(statuses, [])
})
