type OriginEnvironment = Readonly<Record<string, string | undefined>>

// Set by the Vercel platform at build and runtime. They are server-owned hostnames and are
// never read from client-supplied Host / X-Forwarded-* headers.
const PLATFORM_ORIGIN_VARIABLES = [
  "VERCEL_PROJECT_PRODUCTION_URL",
  "VERCEL_BRANCH_URL",
  "VERCEL_URL",
] as const

const LOOPBACK_HOSTNAMES = new Set(["localhost", "127.0.0.1", "::1", "[::1]"])
const PLATFORM_HOST_PATTERN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::\d{1,5})?$/i

function isLoopbackHostname(hostname: string): boolean {
  return LOOPBACK_HOSTNAMES.has(hostname.toLowerCase())
}

function normalizeConfiguredOrigin(value: string, allowLoopbackHttp: boolean): string | null {
  const raw = value.trim()
  if (!raw || raw.toLowerCase() === "null" || raw.includes("*")) return null
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    return null
  }
  if (url.username || url.password || url.pathname !== "/" || url.search || url.hash) return null
  if (url.protocol === "https:") return url.origin
  if (allowLoopbackHttp && url.protocol === "http:" && isLoopbackHostname(url.hostname)) return url.origin
  return null
}

function normalizePlatformOrigin(value: string | undefined): string | null {
  const raw = value?.trim()
  if (!raw || !PLATFORM_HOST_PATTERN.test(raw)) return null
  try {
    const url = new URL(`https://${raw}`)
    return url.hostname ? url.origin : null
  } catch {
    return null
  }
}

export type TrustedOriginConfig = {
  canonical: string | null
  approved: string[]
  platform: string[]
  trusted: string[]
}

export function trustedOriginConfig(env: OriginEnvironment = process.env): TrustedOriginConfig {
  const production = env.NODE_ENV === "production"
  const allowLoopbackHttp = !production

  const explicitCanonical = env.FX1_APP_ORIGIN
    ? normalizeConfiguredOrigin(env.FX1_APP_ORIGIN, allowLoopbackHttp)
    : null
  const approved = (env.FX1_APPROVED_ORIGINS ?? "")
    .split(/[,\s]+/)
    .map((entry) => normalizeConfiguredOrigin(entry, allowLoopbackHttp))
    .filter((origin): origin is string => origin !== null)
  const platform = PLATFORM_ORIGIN_VARIABLES
    .map((name) => normalizePlatformOrigin(env[name]))
    .filter((origin): origin is string => origin !== null)

  // Explicit configuration wins; on Vercel the platform production domain is the trusted fallback.
  const canonical = explicitCanonical ?? (production ? platform[0] ?? null : null)
  const trusted = [...new Set([...(canonical ? [canonical] : []), ...approved, ...platform])]
  return {
    canonical,
    approved: [...new Set(approved)],
    platform: [...new Set(platform)],
    trusted,
  }
}

export function parseOriginHeader(value: string | null): string | null {
  if (value === null) return null
  const raw = value.trim()
  if (!raw || raw.toLowerCase() === "null" || raw.includes("*")) return null
  try {
    const url = new URL(raw)
    if (url.username || url.password || url.pathname !== "/" || url.search || url.hash) return null
    if (url.protocol !== "https:" && url.protocol !== "http:") return null
    const serialized = url.origin
    // Reject malformed values such as `https://canonical.example/something` or embedded credentials.
    if (raw.toLowerCase().replace(/\/$/, "") !== serialized.toLowerCase()) return null
    return serialized
  } catch {
    return null
  }
}

export function requestUrlOrigin(request: Request): string | null {
  try {
    const url = new URL(request.url)
    if (url.protocol !== "https:" && url.protocol !== "http:") return null
    return url.origin
  } catch {
    return null
  }
}

export type OriginCheckOptions = {
  /** Allow `Sec-Fetch-Site: same-origin` when Origin is absent. Defaults to safe methods only. */
  allowFetchSiteFallback?: boolean
}

export function isTrustedRequestOrigin(request: Request, options: OriginCheckOptions = {}): boolean {
  const env = process.env
  const rawOrigin = request.headers.get("origin")
  const method = request.method.toUpperCase()
  const safeMethod = method === "GET" || method === "HEAD"

  if (rawOrigin === null || rawOrigin.trim() === "") {
    const allowFallback = options.allowFetchSiteFallback ?? safeMethod
    return allowFallback && request.headers.get("sec-fetch-site") === "same-origin"
  }

  const origin = parseOriginHeader(rawOrigin)
  if (!origin) return false

  const { trusted } = trustedOriginConfig(env)
  if (trusted.includes(origin)) return true

  // Local development and unit tests keep exact same-origin matching. Production never
  // derives trust from request.url because proxies may reconstruct it from internal hosts.
  if (env.NODE_ENV !== "production") {
    return origin === requestUrlOrigin(request)
  }
  return false
}

function boundedHeaderValue(value: string | null, maxLength = 120): string | null {
  if (value === null) return null
  const cleaned = value.replace(/[^\x20-\x7e]/g, "?").trim().slice(0, maxLength)
  return cleaned || null
}

/** Safe, bounded diagnostic fields for audit logs. Never includes cookies, tokens or bodies. */
export function originDiagnostic(request: Request) {
  const rawOrigin = request.headers.get("origin")
  const parsedOrigin = parseOriginHeader(rawOrigin)
  return {
    origin: parsedOrigin ?? boundedHeaderValue(rawOrigin),
    originValid: parsedOrigin !== null,
    requestUrlOrigin: requestUrlOrigin(request),
    host: boundedHeaderValue(request.headers.get("host")),
    forwardedHost: boundedHeaderValue(request.headers.get("x-forwarded-host")),
    forwardedProto: boundedHeaderValue(request.headers.get("x-forwarded-proto"), 20),
    secFetchSite: boundedHeaderValue(request.headers.get("sec-fetch-site"), 20),
    trustedOriginCount: trustedOriginConfig().trusted.length,
  }
}
