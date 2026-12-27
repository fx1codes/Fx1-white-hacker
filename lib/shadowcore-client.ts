import { createHash, randomBytes, sign, type KeyObject } from "node:crypto"
import {
  OWNER_ASSERTION_HEADER,
  OWNER_SESSION_REVOCATION_PATH,
  createOwnerSessionAssertion,
  type OwnerSessionAssertionClaims,
  type OwnerSessionContext,
  type OwnerSessionScope,
} from "./owner-session-assertion.ts"
import {
  SHADOWCORE_MANDATORY_PERMISSIONS,
  evaluateShadowcoreConfig,
  type ShadowcoreConfigCheck,
  type ShadowcoreConfigEnvironment,
  type ShadowcoreConfigEvaluation,
  type ShadowcorePortalValues,
} from "./shadowcore-config.ts"
import { readPortalShadowcoreConfig } from "./shadowcore-config-store.ts"

const SERVICE_ID = "white-hacker"
const VERIFY_PATH = "/api/integrations/white-hacker/v1/auth/verify"
const STATUS_PATH = "/api/integrations/white-hacker/v1/status"
const CAPABILITIES_PATH = "/api/integrations/white-hacker/v1/capabilities"
export const COMMAND_CENTRE_STATUS_PATH = "/api/integrations/white-hacker/v1/command-centre/status"
export const COMMAND_CENTRE_COMMANDS_PATH = "/api/integrations/white-hacker/v1/command-centre/commands"
export const COMMAND_CENTRE_OWNER_SCOPE = "devices:read" as const
const REQUIRED_PERMISSIONS = ["service:verify", "service:status:read"] as const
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

type ClientEnvironment = ShadowcoreConfigEnvironment & {
  SHADOWCORE_ORIGIN?: string
  SHADOWCORE_SERVICE_KEY_ID?: string
  SHADOWCORE_SERVICE_PRIVATE_KEY?: string
  SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV?: string
}

export type ClientOptions = {
  env?: ClientEnvironment
  fetcher?: typeof fetch
  now?: () => number
  nonceFactory?: () => string
  timeoutMs?: number
  onTiming?: (phase: "signature_generation", durationMs: number) => void
  /** Verified WHITE HACKER owner session to propagate as a signed short-lived assertion. */
  ownerSession?: OwnerSessionContext
  onOwnerAssertion?: (claims: OwnerSessionAssertionClaims) => void
  /** Portal-saved values (already decrypted server-side) used when the environment leaves fields empty. */
  portalConfig?: ShadowcorePortalValues
  /** Pre-resolved evaluation, used internally to avoid repeating the portal store lookup. */
  resolvedEvaluation?: ShadowcoreConfigEvaluation
}

type ClientConfiguration = {
  origin: URL
  keyId: string
  privateKey: KeyObject
}

type ResolvedClientConfiguration = {
  env: ClientEnvironment
  evaluation: ShadowcoreConfigEvaluation
  config: ClientConfiguration | null
  anyPresent: boolean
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
  | "learning/observations"
  | "learning/feedback"
  | "learning/records/review"
  | "learning/records/delete"
  | "brain/query"

const OWNER_SCOPE_BY_ENDPOINT: Record<LearningEndpoint, OwnerSessionScope | null> = {
  "learning/status": null,
  "learning/read": "learning:read",
  "learning/devices/register": "devices:manage",
  "learning/devices/revoke": "devices:manage",
  "learning/records/lesson": "learning:write",
  "learning/observations": "observations:write",
  "learning/feedback": "feedback:write",
  "learning/records/review": "learning:review",
  // Irreversible deletion is authorized only by its own explicit scope. It is
  // never inferred from learning:review.
  "learning/records/delete": "learning:delete",
  "brain/query": "brain:query",
}

export function ownerScopeForEndpoint(endpoint: LearningEndpoint): OwnerSessionScope | null {
  return OWNER_SCOPE_BY_ENDPOINT[endpoint]
}

const LEARNING_PATHS: Record<LearningEndpoint, string> = {
  "learning/status": "/api/integrations/white-hacker/v1/learning/status",
  "learning/read": "/api/integrations/white-hacker/v1/learning/read",
  "learning/devices/register": "/api/integrations/white-hacker/v1/learning/devices/register",
  "learning/devices/revoke": "/api/integrations/white-hacker/v1/learning/devices/revoke",
  "learning/records/lesson": "/api/integrations/white-hacker/v1/learning/records/lesson",
  "learning/observations": "/api/integrations/white-hacker/v1/learning/observations",
  "learning/feedback": "/api/integrations/white-hacker/v1/learning/feedback",
  "learning/records/review": "/api/integrations/white-hacker/v1/learning/records/review",
  "learning/records/delete": "/api/integrations/white-hacker/v1/learning/records/delete",
  "brain/query": "/api/integrations/white-hacker/v1/brain/query",
}

const RECORD_ACTION_ENDPOINTS = new Set<LearningEndpoint>(["learning/records/review", "learning/records/delete"])
const RECORD_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

/**
 * Resolves the effective configuration. Environment variables are authoritative;
 * portal-saved values (decrypted from the workstation database) fill only what the
 * environment leaves empty. When a caller passes `env` explicitly (tests, scripts),
 * the portal store is not consulted unless `portalConfig` is supplied.
 */
async function resolveClientConfiguration(options: ClientOptions): Promise<ResolvedClientConfiguration> {
  const env = (options.env ?? process.env) as ClientEnvironment
  let evaluation = options.resolvedEvaluation
  if (!evaluation) {
    if (options.portalConfig) {
      evaluation = evaluateShadowcoreConfig(env, options.portalConfig)
    } else if (options.env) {
      evaluation = evaluateShadowcoreConfig(env, {})
    } else {
      const portal = await readPortalShadowcoreConfig(env)
      evaluation = evaluateShadowcoreConfig(env, portal.values ?? {})
    }
  }
  const { origin, keyId, privateKey } = evaluation.resolved
  const config: ClientConfiguration | null = origin && keyId && privateKey ? { origin, keyId, privateKey } : null
  return { env, evaluation, config, anyPresent: evaluation.serviceChannel.anyPresent }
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

type RequestOptions = Required<Pick<ClientOptions, "fetcher" | "now" | "nonceFactory" | "timeoutMs">> &
  Pick<ClientOptions, "onTiming" | "env" | "ownerSession" | "onOwnerAssertion">

async function requestEndpoint(
  config: ClientConfiguration,
  path: string,
  options: RequestOptions,
  method = "GET",
  payload?: Record<string, unknown>,
  ownerScope?: OwnerSessionScope | null,
): Promise<EndpointResponse> {
  let body: string | undefined
  let headers: Record<string, string> | null
  let target: URL
  try {
    const timestamp = Math.floor(options.now() / 1000).toString()
    const nonce = options.nonceFactory()
    body = payload === undefined ? undefined : JSON.stringify(payload)
    const rawBody = Buffer.from(body ?? "", "utf8")
    let ownerAssertion: string | undefined
    if (options.ownerSession) {
      // Owner assertions are bound to the exact service request nonce; a privileged
      // call without a permitted owner scope cannot be signed.
      if (!ownerScope) return { state: "configuration_error" }
      const assertion = createOwnerSessionAssertion(
        {
          ...options.ownerSession,
          scopes: [ownerScope],
          requestNonce: nonce,
          now: options.now(),
        },
        { env: (options.env ?? process.env) as Record<string, string | undefined> },
      )
      if (!assertion) return { state: "configuration_error" }
      ownerAssertion = assertion.token
      try {
        options.onOwnerAssertion?.(assertion.claims)
      } catch {
        // Optional observers cannot affect request signing.
      }
    }
    headers = createRequestHeaders(config, method, path, timestamp, nonce, rawBody, options.onTiming)
    if (headers && ownerAssertion) headers[OWNER_ASSERTION_HEADER] = ownerAssertion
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

export function isShadowcoreFallbackAllowed(result: ShadowcoreEndpointResult): boolean {
  return result.state === "not_configured" || result.state === "service_unavailable"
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
  const resolved = await resolveClientConfiguration(options)
  const config = resolved.config
  if (!config) return { state: "not_configured" }

  const requestOptions = {
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    onTiming: options.onTiming,
    env: resolved.env,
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

export type ShadowcoreCheckState =
  | "verified"
  | "not_configured"
  | "configuration_error"
  | "authentication_failed"
  | "permission_denied"
  | "endpoint_missing"
  | "rate_limited"
  | "unavailable"
  | "rejected"

export type ShadowcoreConfigurationSummary = {
  origin: boolean
  keyId: boolean
  privateKey: boolean
  originHost: string | null
  localInsecureDevAllowed: boolean
}

export type ShadowcoreCapabilitiesSummary = {
  state: ShadowcoreCheckState
  apiVersion: string | null
  engine: string | null
  conversation: { endpoint: string; streaming: boolean } | null
  reasoning: string[]
  providers: string[]
  memory: string[]
  unavailable: string[]
}

export type ShadowcorePermissionCoverage = {
  requested: string[]
  granted: string[] | null
  missing: string[] | null
}

export type ShadowcoreDiagnostics = {
  overall: ShadowcoreStatus["state"] | "configuration_error"
  configuration: ShadowcoreConfigurationSummary
  configurationChecks: ShadowcoreConfigCheck[]
  publicKeyPem: string | null
  publicKeyFingerprint: string | null
  deviceCredential: { configured: boolean; valid: boolean; deviceIdPresent: boolean; tokenPresent: boolean }
  permissionCoverage: ShadowcorePermissionCoverage
  verify: { state: ShadowcoreCheckState; permissions: string[] | null; keyIdMatches: boolean | null }
  status: { state: ShadowcoreCheckState; checkedAt: string | null }
  learning: { state: ShadowcoreCheckState; storage: string | null }
  capabilities: ShadowcoreCapabilitiesSummary
  timingMs: number | null
}

function describeEndpointState(result: ShadowcoreEndpointResult): ShadowcoreCheckState {
  switch (result.state) {
    case "response": return "verified"
    case "not_configured": return "not_configured"
    case "configuration_error": return "configuration_error"
    case "authentication_failed": return "authentication_failed"
    case "permission_denied": return "permission_denied"
    case "endpoint_not_found": return "endpoint_missing"
    case "rate_limited": return "rate_limited"
    case "service_unavailable": return "unavailable"
    default: return "rejected"
  }
}

/** Environment-only presence summary. Never exposes secret values. */
export function describeShadowcoreConfiguration(env: ClientEnvironment = process.env): ShadowcoreConfigurationSummary {
  const originValue = env.SHADOWCORE_ORIGIN?.trim()
  let originHost: string | null = null
  if (originValue) {
    try {
      const origin = new URL(originValue)
      originHost = origin.username || origin.password ? null : origin.host
    } catch {
      originHost = null
    }
  }
  return {
    origin: Boolean(originValue),
    keyId: Boolean(env.SHADOWCORE_SERVICE_KEY_ID?.trim()),
    privateKey: Boolean(env.SHADOWCORE_SERVICE_PRIVATE_KEY?.trim()),
    originHost,
    localInsecureDevAllowed: env.NODE_ENV === "development" && env.SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV === "true",
  }
}

function summarizeConfiguration(evaluation: ShadowcoreConfigEvaluation, env: ClientEnvironment): ShadowcoreConfigurationSummary {
  const check = (field: ShadowcoreConfigCheck["field"]) => evaluation.checks.find((entry) => entry.field === field)
  const origin = evaluation.resolved.origin
  return {
    origin: Boolean(check("origin")?.present),
    keyId: Boolean(check("keyId")?.present),
    privateKey: Boolean(check("privateKey")?.present),
    originHost: origin ? origin.host : null,
    localInsecureDevAllowed: evaluation.resolved.allowInsecureLocalDev && env.NODE_ENV === "development",
  }
}

function parseCapabilities(payload: unknown): Omit<ShadowcoreCapabilitiesSummary, "state"> | null {
  if (!isRecord(payload) || typeof payload.apiVersion !== "string" || typeof payload.engine !== "string") return null
  const capabilities = payload.capabilities
  if (!isRecord(capabilities)) return null
  const conversation = capabilities.conversation
  if (!isRecord(conversation) || typeof conversation.endpoint !== "string" || typeof conversation.streaming !== "boolean") {
    return null
  }
  const stringList = (value: unknown): string[] | null =>
    Array.isArray(value) && value.every((item) => typeof item === "string") ? value as string[] : null
  const reasoning = stringList(capabilities.reasoning)
  const providers = stringList(capabilities.providers)
  const memory = stringList(capabilities.memory)
  const unavailable = stringList(payload.unavailable)
  if (!reasoning || !providers || !memory || !unavailable) return null
  return {
    apiVersion: payload.apiVersion,
    engine: payload.engine,
    conversation: { endpoint: conversation.endpoint, streaming: conversation.streaming },
    reasoning,
    providers,
    memory,
    unavailable,
  }
}

/** Signed read-only capabilities probe: reports what SHADOWCORE declares, not provider liveness. */
export async function fetchShadowcoreCapabilities(options: ClientOptions = {}): Promise<ShadowcoreCapabilitiesSummary> {
  const resolved = await resolveClientConfiguration(options)
  const empty: ShadowcoreCapabilitiesSummary = {
    state: "not_configured",
    apiVersion: null,
    engine: null,
    conversation: null,
    reasoning: [],
    providers: [],
    memory: [],
    unavailable: [],
  }
  if (!resolved.config) {
    return { ...empty, state: resolved.anyPresent ? "configuration_error" : "not_configured" }
  }
  const requestOptions = {
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    env: resolved.env,
  }
  const response = await requestEndpoint(resolved.config, CAPABILITIES_PATH, requestOptions)
  if (response.state !== "response") return { ...empty, state: describeEndpointState(response) }
  const parsed = parseCapabilities(response.payload)
  return parsed ? { ...empty, ...parsed, state: "verified" } : { ...empty, state: "rejected" }
}

function emptyCapabilities(state: ShadowcoreCheckState): ShadowcoreCapabilitiesSummary {
  return {
    state,
    apiVersion: null,
    engine: null,
    conversation: null,
    reasoning: [],
    providers: [],
    memory: [],
    unavailable: [],
  }
}

function permissionCoverage(evaluation: ShadowcoreConfigEvaluation, granted: string[] | null): ShadowcorePermissionCoverage {
  const requested = [...SHADOWCORE_MANDATORY_PERMISSIONS, ...evaluation.resolved.requestedPermissions]
  return {
    requested,
    granted,
    missing: granted ? requested.filter((permission) => !granted.includes(permission)) : null,
  }
}

/**
 * Runs the signed, read-only integration checks (auth verify, service status,
 * learning storage status, declared capabilities) without triggering inference.
 * Never returns keys or configuration values.
 */
export async function diagnoseShadowcore(options: ClientOptions = {}): Promise<ShadowcoreDiagnostics> {
  const resolved = await resolveClientConfiguration(options)
  const { evaluation, env } = resolved
  const configuration = summarizeConfiguration(evaluation, env)
  const deviceCredential = {
    configured: evaluation.deviceCredential.configured,
    valid: evaluation.deviceCredential.valid,
    deviceIdPresent: Boolean(evaluation.checks.find((check) => check.field === "deviceId")?.present),
    tokenPresent: Boolean(evaluation.checks.find((check) => check.field === "deviceToken")?.present),
  }
  const emptyDiagnostics = (overall: ShadowcoreDiagnostics["overall"], verifyState: ShadowcoreCheckState): ShadowcoreDiagnostics => ({
    overall,
    configuration,
    configurationChecks: evaluation.checks,
    publicKeyPem: evaluation.publicKeyPem,
    publicKeyFingerprint: evaluation.publicKeyFingerprint,
    deviceCredential,
    permissionCoverage: permissionCoverage(evaluation, null),
    verify: { state: verifyState, permissions: null, keyIdMatches: null },
    status: { state: "not_configured", checkedAt: null },
    learning: { state: "not_configured", storage: null },
    capabilities: emptyCapabilities("not_configured"),
    timingMs: null,
  })
  const config = resolved.config
  if (!config) {
    return evaluation.serviceChannel.anyPresent
      ? emptyDiagnostics("configuration_error", "configuration_error")
      : emptyDiagnostics("not_configured", "not_configured")
  }

  const timing: { value: number | null } = { value: null }
  const requestOptions = {
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    onTiming: (phase: "signature_generation", durationMs: number) => {
      if (phase === "signature_generation") timing.value = Math.round(durationMs * 100) / 100
    },
    env,
  }

  const verification = await requestEndpoint(config, VERIFY_PATH, requestOptions)
  const verifyState = describeEndpointState(verification)
  const permissions = verification.state === "response" && isRecord(verification.payload) && Array.isArray(verification.payload.permissions)
    && verification.payload.permissions.every((item) => typeof item === "string")
    ? verification.payload.permissions as string[]
    : null
  const keyIdMatches = verification.state === "response" && isRecord(verification.payload) && typeof verification.payload.keyId === "string"
    ? verification.payload.keyId === config.keyId
    : null
  const verifyOk = verification.state === "response" && isVerificationResponse(verification.payload, config.keyId)

  const statusResponse = await requestEndpoint(config, STATUS_PATH, requestOptions)
  const checkedAt = statusResponse.state === "response" ? getCheckedAt(statusResponse.payload) : null
  const statusState: ShadowcoreCheckState = statusResponse.state === "response"
    ? (checkedAt ? "verified" : "rejected")
    : describeEndpointState(statusResponse)
  const learningResponse = await callShadowcoreLearning("learning/status", undefined, { ...options, resolvedEvaluation: evaluation })
  const learningState: ShadowcoreCheckState = learningResponse.state === "response" ? "verified" : describeEndpointState(learningResponse)
  const learningStorage = learningResponse.state === "response" && isRecord(learningResponse.payload) && typeof learningResponse.payload.learningStorage === "string"
    ? learningResponse.payload.learningStorage
    : null

  const capabilitiesResponse = await requestEndpoint(config, CAPABILITIES_PATH, requestOptions)
  const capabilitiesState = capabilitiesResponse.state === "response" ? "verified" : describeEndpointState(capabilitiesResponse)
  const parsedCapabilities = capabilitiesResponse.state === "response" ? parseCapabilities(capabilitiesResponse.payload) : null
  const capabilities: ShadowcoreCapabilitiesSummary = capabilitiesResponse.state !== "response"
    ? emptyCapabilities(capabilitiesState)
    : parsedCapabilities
      ? { ...parsedCapabilities, state: "verified" }
      : emptyCapabilities("rejected")

  let overall: ShadowcoreDiagnostics["overall"]
  if (!verifyOk) {
    overall = verification.state === "response" || verification.state === "permission_denied" || verification.state === "authentication_failed"
      ? "authentication_failed"
      : "service_unavailable"
  } else if (!checkedAt || statusState !== "verified") {
    overall = "service_unavailable"
  } else {
    const ageMs = requestOptions.now() - Date.parse(checkedAt)
    overall = ageMs > MAX_STATUS_AGE_MS || ageMs < -MAX_FUTURE_STATUS_SKEW_MS ? "stale" : "verified"
  }

  return {
    overall,
    configuration,
    configurationChecks: evaluation.checks,
    publicKeyPem: evaluation.publicKeyPem,
    publicKeyFingerprint: evaluation.publicKeyFingerprint,
    deviceCredential,
    permissionCoverage: permissionCoverage(evaluation, verifyOk ? permissions : null),
    verify: { state: verifyOk ? "verified" : verifyState === "verified" ? "rejected" : verifyState, permissions, keyIdMatches },
    status: { state: statusState, checkedAt },
    learning: { state: learningState, storage: learningStorage },
    capabilities,
    timingMs: timing.value,
  }
}

export async function callShadowcoreLearning(
  endpoint: LearningEndpoint,
  payload?: Record<string, unknown>,
  options: ClientOptions = {},
): Promise<ShadowcoreEndpointResult> {
  const resolved = await resolveClientConfiguration(options)
  const config = resolved.config
  if (!config) return resolved.anyPresent
    ? { state: "configuration_error" }
    : { state: "not_configured" }
  const requestOptions = {
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    onTiming: options.onTiming,
    env: resolved.env,
    ownerSession: OWNER_SCOPE_BY_ENDPOINT[endpoint] ? options.ownerSession : undefined,
    onOwnerAssertion: options.onOwnerAssertion,
  }
  const path = LEARNING_PATHS[endpoint]
  let resolvedPath = path
  if (RECORD_ACTION_ENDPOINTS.has(endpoint)) {
    const recordId = typeof payload?.recordId === "string" ? payload.recordId : ""
    if (!RECORD_ID_PATTERN.test(recordId)) return { state: "invalid_request", status: 400 }
    const action = endpoint === "learning/records/delete" ? "delete" : "review"
    resolvedPath = `/api/integrations/white-hacker/v1/learning/records/${encodeURIComponent(recordId)}/${action}`
  }
  return requestEndpoint(
    config,
    resolvedPath,
    requestOptions,
    endpoint === "learning/status" ? "GET" : "POST",
    endpoint === "learning/status" ? undefined : payload,
    OWNER_SCOPE_BY_ENDPOINT[endpoint],
  )
}

export type ShadowcoreHeartAuthorizationResult =
  | { state: "verified"; permission: OwnerSessionScope; permissions: string[] }
  | {
      state:
        | "not_configured"
        | "configuration_error"
        | "authentication_failed"
        | "permission_denied"
        | "invalid_request"
        | "endpoint_not_found"
        | "rate_limited"
        | "service_unavailable"
        | "request_rejected"
        | "upstream_error"
        | "protocol_error"
      permission: OwnerSessionScope
    }

/**
 * Validates the WHITE HACKER service identity and required owner permission
 * with SHADOWCORE HEART before a privileged call is attempted. When an owner
 * session is supplied the signed, nonce-bound owner assertion is carried on
 * the HEART verification request as well.
 */
export async function verifyShadowcoreHeartAuthorization(
  permission: OwnerSessionScope,
  options: ClientOptions = {},
): Promise<ShadowcoreHeartAuthorizationResult> {
  const resolved = await resolveClientConfiguration(options)
  const config = resolved.config
  if (!config) {
    return { state: resolved.anyPresent ? "configuration_error" : "not_configured", permission }
  }
  const requestOptions = {
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    onTiming: options.onTiming,
    env: resolved.env,
    ownerSession: options.ownerSession,
    onOwnerAssertion: options.onOwnerAssertion,
  }
  const verification = await requestEndpoint(config, VERIFY_PATH, requestOptions, "GET", undefined, permission)
  if (verification.state !== "response") {
    switch (verification.state) {
      case "not_configured":
      case "configuration_error":
      case "authentication_failed":
      case "permission_denied":
      case "invalid_request":
      case "endpoint_not_found":
      case "rate_limited":
      case "service_unavailable":
      case "request_rejected":
      case "upstream_error":
      case "protocol_error":
        return { state: verification.state, permission }
      default:
        return { state: "request_rejected", permission }
    }
  }
  const payload = verification.payload
  if (!isRecord(payload) || payload.authenticated !== true || payload.serviceId !== SERVICE_ID || payload.keyId !== config.keyId) {
    return { state: "protocol_error", permission }
  }
  const permissions = Array.isArray(payload.permissions)
    ? payload.permissions.filter((item): item is string => typeof item === "string")
    : []
  if (!permissions.includes("service:verify")) return { state: "permission_denied", permission }
  if (!permissions.includes(permission)) return { state: "permission_denied", permission }
  return { state: "verified", permission, permissions }
}

/**
 * Propagates a revoked WHITE HACKER owner session or device to SHADOWCORE HEART.
 * Requires the SHADOWCORE contract endpoint documented in docs/OWNER_SESSION_HEART_CONTRACT.md.
 */
export async function callShadowcoreOwnerRevocation(
  payload: Record<string, unknown>,
  options: ClientOptions = {},
): Promise<ShadowcoreEndpointResult> {
  const resolved = await resolveClientConfiguration(options)
  const config = resolved.config
  if (!config) return resolved.anyPresent
    ? { state: "configuration_error" }
    : { state: "not_configured" }
  const requestOptions = {
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    onTiming: options.onTiming,
    env: resolved.env,
  }
  return requestEndpoint(config, OWNER_SESSION_REVOCATION_PATH, requestOptions, "POST", payload)
}

export type ShadowcoreCommandCentreTarget = "status" | "commands"

/**
 * Signed POST to the proposed SHADOWCORE Command Centre contract. The request
 * carries the FX1-SERVICE-REQUEST-V1 signature plus a fresh, nonce-bound
 * FX1-OWNER-SESSION-V1 assertion scoped to `devices:read`. Owner-session
 * context is required: the adapter never sends a Command Centre request without
 * a server-verified WHITE HACKER owner session.
 */
export async function callShadowcoreCommandCentre(
  target: ShadowcoreCommandCentreTarget,
  payload: Record<string, unknown>,
  options: ClientOptions = {},
): Promise<ShadowcoreEndpointResult> {
  const resolved = await resolveClientConfiguration(options)
  const config = resolved.config
  if (!config) return resolved.anyPresent
    ? { state: "configuration_error" }
    : { state: "not_configured" }
  if (!options.ownerSession) return { state: "configuration_error" }
  const requestOptions = {
    fetcher: options.fetcher ?? globalThis.fetch,
    now: options.now ?? Date.now,
    nonceFactory: options.nonceFactory ?? (() => randomBytes(32).toString("base64url")),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    onTiming: options.onTiming,
    env: resolved.env,
    ownerSession: options.ownerSession,
    onOwnerAssertion: options.onOwnerAssertion,
  }
  return requestEndpoint(
    config,
    target === "status" ? COMMAND_CENTRE_STATUS_PATH : COMMAND_CENTRE_COMMANDS_PATH,
    requestOptions,
    "POST",
    payload,
    COMMAND_CENTRE_OWNER_SCOPE,
  )
}
