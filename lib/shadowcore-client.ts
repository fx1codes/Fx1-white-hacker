import { createHash, createPrivateKey, randomBytes, sign, type KeyObject } from "node:crypto"

const SERVICE_ID = "white-hacker"
const VERIFY_PATH = "/api/integrations/white-hacker/v1/auth/verify"
const STATUS_PATH = "/api/integrations/white-hacker/v1/status"
const REQUIRED_PERMISSIONS = ["service:verify", "service:status:read"] as const
const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,128}$/
const DEFAULT_TIMEOUT_MS = 3_000
const MAX_STATUS_AGE_MS = 90_000
const MAX_FUTURE_STATUS_SKEW_MS = 60_000

if (typeof window !== "undefined") {
  throw new Error("The SHADOWCORE client is server-only.")
}

export type ShadowcoreStatus =
  | { state: "not_configured" }
  | { state: "authentication_failed" }
  | { state: "service_unavailable" }
  | { state: "verified"; serviceId: typeof SERVICE_ID; status: "available"; checkedAt: string }
  | { state: "stale"; checkedAt: string }

type ClientEnvironment = {
  NODE_ENV?: string
  SHADOWCORE_ORIGIN?: string
  SHADOWCORE_SERVICE_KEY_ID?: string
  SHADOWCORE_SERVICE_PRIVATE_KEY?: string
  SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV?: string
}

type ClientOptions = {
  env?: ClientEnvironment
  fetcher?: typeof fetch
  now?: () => number
  nonceFactory?: () => string
  timeoutMs?: number
  onTiming?: (phase: "signature_generation", durationMs: number) => void
}

type ClientConfiguration = {
  origin: URL
  keyId: string
  privateKey: KeyObject
}

export type ShadowcoreEndpointResult =
  | { state: "not_configured" }
  | { state: "configuration_error" }
  | { state: "authentication_failed" }
  | { state: "permission_denied" }
  | { state: "invalid_request"; status: 400 }
  | { state: "endpoint_not_found"; status: 404 }
  | { state: "rate_limited"; status: 429 }
  | { state: "request_rejected"; status: number }
  | { state: "upstream_error"; status: number }
  | { state: "service_unavailable"; reason: "network_failure" | "timeout" | "http_503" }
  | { state: "protocol_error"; reason: "invalid_success_json" }
  | { state: "response"; payload: unknown; status: number }

type EndpointResponse = ShadowcoreEndpointResult

export type LearningEndpoint =
  | "learning/status"
  | "learning/read"
  | "learning/devices/register"
  | "learning/devices/revoke"
  | "learning/records/lesson"
  | "learning/records/instruction"
  | "learning/records/delete"
  | "learning/observations"
  | "learning/feedback"
  | "learning/records/review"
  | "brain/query"

const LEARNING_PATHS: Record<LearningEndpoint, string> = {
  "learning/status": "/api/integrations/white-hacker/v1/learning/status",
  "learning/read": "/api/integrations/white-hacker/v1/learning/read",
  "learning/devices/register": "/api/integrations/white-hacker/v1/learning/devices/register",
  "learning/devices/revoke": "/api/integrations/white-hacker/v1/learning/devices/revoke",
  "learning/records/lesson": "/api/integrations/white-hacker/v1/learning/records/lesson",
  "learning/records/instruction": "/api/integrations/white-hacker/v1/learning/records/instruction",
  "learning/records/delete": "/api/integrations/white-hacker/v1/learning/records",
  "learning/observations": "/api/integrations/white-hacker/v1/learning/observations",
  "learning/feedback": "/api/integrations/white-hacker/v1/learning/feedback",
  "learning/records/review": "/api/integrations/white-hacker/v1/learning/records/review",
  "brain/query": "/api/integrations/white-hacker/v1/brain/query",
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function isLoopbackHostname(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "::1"
}

function loadConfiguration(env: ClientEnvironment): ClientConfiguration | null {
  const originValue = env.SHADOWCORE_ORIGIN?.trim()
  const keyId = env.SHADOWCORE_SERVICE_KEY_ID?.trim()
  const privateKeyValue = env.SHADOWCORE_SERVICE_PRIVATE_KEY
  if (!originValue || !keyId || !privateKeyValue || !KEY_ID_PATTERN.test(keyId)) return null

  try {
    const origin = new URL(originValue)
    if (origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) return null

    const localDevelopment =
      env.NODE_ENV === "development" &&
      env.SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV === "true" &&
      isLoopbackHostname(origin.hostname)
    if (origin.protocol !== "https:" && !(origin.protocol === "http:" && localDevelopment)) return null

    const privateKey = createPrivateKey(privateKeyValue.replace(/\\n/g, "\n"))
    if (privateKey.type !== "private" || privateKey.asymmetricKeyType !== "ed25519") return null

    return { origin, keyId, privateKey }
  } catch {
    return null
  }
}

export function canonicalizeShadowcoreRequest(params: {
  serviceId: string
  keyId: string
  method: string
  originalUrl: string
  timestamp: string
  nonce: string
  rawBody: Uint8Array
}): Buffer {
  const bodyHash = createHash("sha256").update(params.rawBody).digest("hex")
  return Buffer.from(
    JSON.stringify([
      "FX1-SERVICE-REQUEST-V1",
      params.serviceId,
      params.keyId,
      params.method.toUpperCase(),
      params.originalUrl,
      params.timestamp,
      params.nonce,
      bodyHash,
    ]),
    "utf8",
  )
}

function createRequestHeaders(
  config: ClientConfiguration,
  method: string,
  originalUrl: string,
  timestamp: string,
  nonce: string,
  rawBody: Uint8Array,
  onTiming?: ClientOptions["onTiming"],
): Record<string, string> | null {
  if (!/^\d{10}$/.test(timestamp) || !NONCE_PATTERN.test(nonce)) return null

  const canonicalPayload = canonicalizeShadowcoreRequest({
    serviceId: SERVICE_ID,
    keyId: config.keyId,
    method,
    originalUrl,
    timestamp,
    nonce,
    rawBody,
  })

  const signingStartedAt = performance.now()
  const signature = sign(null, canonicalPayload, config.privateKey).toString("base64url")
  try {
    onTiming?.("signature_generation", performance.now() - signingStartedAt)
  } catch {
    // Optional diagnostics cannot affect request signing.
  }

  return {
    Accept: "application/json",
    ...(rawBody.byteLength ? { "Content-Type": "application/json" } : {}),
    "X-FX1-Service-ID": SERVICE_ID,
    "X-FX1-Key-ID": config.keyId,
    "X-FX1-Timestamp": timestamp,
    "X-FX1-Nonce": nonce,
    "X-FX1-Signature": signature,
  }
}

async function requestEndpoint(
  config: ClientConfiguration,
  path: string,
  options: Required<Pick<ClientOptions, "fetcher" | "now" | "nonceFactory" | "timeoutMs">> & Pick<ClientOptions, "onTiming">,
  method = "GET",
  payload?: Record<string, unknown>,
): Promise<EndpointResponse> {
  let body: string | undefined
  let headers: Record<string, string> | null
  let target: URL
  try {
    const timestamp = Math.floor(options.now() / 1000).toString()
    const nonce = options.nonceFactory()
    body = payload === undefined ? undefined : JSON.stringify(payload)
    const rawBody = Buffer.from(body ?? "", "utf8")
    headers = createRequestHeaders(config, method, path, timestamp, nonce, rawBody, options.onTiming)
    target = new URL(path, config.origin)
  } catch {
    return { state: "configuration_error" }
  }
  if (!headers) return { state: "configuration_error" }

  let response: Response
  try {
    response = await options.fetcher(target, {
      method,
      headers,
      ...(body === undefined ? {} : { body }),
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(options.timeoutMs),
    })
  } catch (error) {
    // Keep the established three-second deadline. A rejected fetch is a
    // transport availability problem; distinguish timeout for callers/logging.
    const timedOut = error instanceof Error &&
      (error.name === "TimeoutError" || error.name === "AbortError")
    return { state: "service_unavailable", reason: timedOut ? "timeout" : "network_failure" }
  }

  if (response.status === 400) return { state: "invalid_request", status: 400 }
  if (response.status === 401) return { state: "authentication_failed" }
  if (response.status === 403) return { state: "permission_denied" }
  if (response.status === 404) return { state: "endpoint_not_found", status: 404 }
  if (response.status === 408 || response.status === 504) {
    return { state: "service_unavailable", reason: "timeout" }
  }
  if (response.status === 429) return { state: "rate_limited", status: 429 }
  if (response.status === 503) return { state: "service_unavailable", reason: "http_503" }
  if (response.status >= 500) return { state: "upstream_error", status: response.status }
  if (!response.ok) return { state: "request_rejected", status: response.status }

  try {
    const responsePayload: unknown = await response.json()
    return { state: "response", payload: responsePayload, status: response.status }
  } catch {
    return { state: "protocol_error", reason: "invalid_success_json" }
  }
}

function hasAnyServiceConfiguration(env: ClientEnvironment): boolean {
  return Boolean(
    env.SHADOWCORE_ORIGIN?.trim() ||
    env.SHADOWCORE_SERVICE_KEY_ID?.trim() ||
    env.SHADOWCORE_SERVICE_PRIVATE_KEY?.trim(),
  )
}

export function isShadowcoreFallbackAllowed(result: ShadowcoreEndpointResult): boolean {
  // A configured central Brain is authoritative. Transport failures must stay
  // visible instead of silently routing private context to a separate provider.
  return result.state === "not_configured"
}

function isVerificationResponse(payload: unknown, keyId: string): boolean {
  if (!isRecord(payload) || payload.authenticated !== true || payload.serviceId !== SERVICE_ID || payload.keyId !== keyId) {
    return false
  }
  const permissions = payload.permissions
  if (!Array.isArray(permissions)) return false
  return REQUIRED_PERMISSIONS.every((permission) => permissions.includes(permission))
}

function getCheckedAt(payload: unknown): string | null {
  if (!isRecord(payload) || payload.serviceId !== SERVICE_ID || payload.status !== "available") return null
  if (typeof payload.checkedAt !== "string") return null
  const parsed = Date.parse(payload.checkedAt)
  if (!Number.isFinite(parsed) || new Date(parsed).toISOString() !== payload.checkedAt) return null
  return payload.checkedAt
}

export async function fetchShadowcoreStatus(options: ClientOptions = {}): Promise<ShadowcoreStatus> {
  const env = options.env ?? process.env
  const config = loadConfiguration(env)
  if (!config) return { state: "not_configured" }

  const requestOptions = {
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    onTiming: options.onTiming,
  }

  const verification = await requestEndpoint(config, VERIFY_PATH, requestOptions)
  if (verification.state !== "response") {
    return verification.state === "permission_denied" || verification.state === "authentication_failed"
      ? { state: "authentication_failed" }
      : { state: "service_unavailable" }
  }
  if (!isVerificationResponse(verification.payload, config.keyId)) {
    return { state: "service_unavailable" }
  }

  const statusResponse = await requestEndpoint(config, STATUS_PATH, requestOptions)
  if (statusResponse.state !== "response") {
    return statusResponse.state === "permission_denied" || statusResponse.state === "authentication_failed"
      ? { state: "authentication_failed" }
      : { state: "service_unavailable" }
  }

  const checkedAt = getCheckedAt(statusResponse.payload)
  if (!checkedAt) return { state: "service_unavailable" }

  const ageMs = requestOptions.now() - Date.parse(checkedAt)
  if (ageMs > MAX_STATUS_AGE_MS || ageMs < -MAX_FUTURE_STATUS_SKEW_MS) {
    return { state: "stale", checkedAt }
  }

  return { state: "verified", serviceId: SERVICE_ID, status: "available", checkedAt }
}

export async function callShadowcoreLearning(
  endpoint: LearningEndpoint,
  payload?: Record<string, unknown>,
  options: ClientOptions = {},
): Promise<ShadowcoreEndpointResult> {
  const env = options.env ?? process.env
  const config = loadConfiguration(env)
  if (!config) return hasAnyServiceConfiguration(env)
    ? { state: "configuration_error" }
    : { state: "not_configured" }
  const requestOptions = {
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    onTiming: options.onTiming,
  }
  const path = LEARNING_PATHS[endpoint]
  const resolvedPath = (endpoint === "learning/records/review" || endpoint === "learning/records/delete") && typeof payload?.recordId === "string"
    ? `/api/integrations/white-hacker/v1/learning/records/${encodeURIComponent(payload.recordId)}/${endpoint === "learning/records/delete" ? "delete" : "review"}`
    : path
  return requestEndpoint(
    config,
    resolvedPath,
    requestOptions,
    endpoint === "learning/status" ? "GET" : "POST",
    endpoint === "learning/status" ? undefined : payload,
  )
}
