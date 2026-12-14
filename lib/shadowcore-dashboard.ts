const STATUS_MAX_AGE_MS = 90_000
const FUTURE_CLOCK_SKEW_MS = 60_000
const REQUEST_TIMEOUT_MS = 8_000

export type ShadowcoreDashboardState =
  | "loading"
  | "not_configured"
  | "authentication_failed"
  | "service_unavailable"
  | "verified"
  | "stale"
  | "error"

export type ShadowcoreDashboardStatus = {
  state: ShadowcoreDashboardState
  checkedAt?: string
}

export const shadowcoreStatusCopy: Record<
  ShadowcoreDashboardState,
  { label: string; detail: string }
> = {
  loading: {
    label: "Checking",
    detail: "Checking authenticated SHADOWCORE service status.",
  },
  not_configured: {
    label: "Not configured",
    detail: "Server-side SHADOWCORE credentials are not configured.",
  },
  authentication_failed: {
    label: "Authentication failed",
    detail: "SHADOWCORE rejected service authentication.",
  },
  service_unavailable: {
    label: "Service unavailable",
    detail: "SHADOWCORE could not be reached or returned an unavailable response.",
  },
  verified: {
    label: "Verified",
    detail: "Authenticated SHADOWCORE service status was verified.",
  },
  stale: {
    label: "Stale",
    detail: "The SHADOWCORE status timestamp is outside the freshness window.",
  },
  error: {
    label: "Status check error",
    detail: "The dashboard could not retrieve the SHADOWCORE status endpoint.",
  },
}

type StatusRequestOptions = {
  fetcher?: typeof fetch
  now?: () => number
  signal?: AbortSignal
}

type StatusPollOptions = {
  load: (signal: AbortSignal) => Promise<ShadowcoreDashboardStatus>
  onStatus: (status: ShadowcoreDashboardStatus) => void
  intervalMs?: number
  schedule?: (callback: () => void, intervalMs: number) => () => void
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isIsoTimestamp(value: unknown): value is string {
  if (typeof value !== "string") return false
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value
}

function unavailableForInvalidPayload(payload: unknown): ShadowcoreDashboardStatus {
  return isRecord(payload) && payload.state === "service_unavailable"
    ? { state: "service_unavailable" }
    : { state: "error" }
}

export async function fetchShadowcoreDashboardStatus(
  options: StatusRequestOptions = {},
): Promise<ShadowcoreDashboardStatus> {
  const controller = new AbortController()
  const timeoutId = globalThis.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)
  const forwardAbort = () => controller.abort()
  if (options.signal?.aborted) controller.abort()
  else options.signal?.addEventListener("abort", forwardAbort, { once: true })

  try {
    const response = await (options.fetcher ?? globalThis.fetch)("/api/shadowcore/status", {
      method: "GET",
      cache: "no-store",
      credentials: "same-origin",
      headers: { Accept: "application/json", "Cache-Control": "no-store" },
      signal: controller.signal,
    })
    let payload: unknown
    try {
      payload = await response.json()
    } catch {
      return { state: "error" }
    }

    if (!isRecord(payload) || typeof payload.state !== "string") {
      return { state: "error" }
    }

    if (payload.state === "not_configured" && response.status === 503) {
      return { state: "not_configured" }
    }
    if (payload.state === "authentication_failed" && response.status === 502) {
      return { state: "authentication_failed" }
    }
    if (payload.state === "service_unavailable" && response.status === 503) {
      return { state: "service_unavailable" }
    }

    if (payload.state === "stale" && response.ok && isIsoTimestamp(payload.checkedAt)) {
      return { state: "stale", checkedAt: payload.checkedAt }
    }
    if (
      payload.state === "verified" &&
      response.ok &&
      payload.serviceId === "white-hacker" &&
      payload.status === "available" &&
      isIsoTimestamp(payload.checkedAt)
    ) {
      const ageMs = (options.now ?? Date.now)() - Date.parse(payload.checkedAt)
      if (ageMs > STATUS_MAX_AGE_MS || ageMs < -FUTURE_CLOCK_SKEW_MS) {
        return { state: "stale", checkedAt: payload.checkedAt }
      }
      return { state: "verified", checkedAt: payload.checkedAt }
    }

    return unavailableForInvalidPayload(payload)
  } catch {
    return { state: "error" }
  } finally {
    globalThis.clearTimeout(timeoutId)
    options.signal?.removeEventListener("abort", forwardAbort)
  }
}

const defaultSchedule: NonNullable<StatusPollOptions["schedule"]> = (callback, intervalMs) => {
  const intervalId = globalThis.setInterval(callback, intervalMs)
  return () => globalThis.clearInterval(intervalId)
}

export function startShadowcoreStatusPolling({
  load,
  onStatus,
  intervalMs = 30_000,
  schedule = defaultSchedule,
}: StatusPollOptions): () => void {
  let active = true
  let inFlight = false
  let controller: AbortController | undefined

  const refresh = async () => {
    if (!active || inFlight) return
    inFlight = true
    const requestController = new AbortController()
    controller = requestController
    try {
      const status = await load(requestController.signal)
      if (active) onStatus(status)
    } catch {
      if (active && !requestController.signal.aborted) onStatus({ state: "error" })
    } finally {
      if (controller === requestController) controller = undefined
      inFlight = false
    }
  }

  void refresh()
  const cancelInterval = schedule(() => void refresh(), intervalMs)
  return () => {
    if (!active) return
    active = false
    cancelInterval()
    controller?.abort()
  }
}
