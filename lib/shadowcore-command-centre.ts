import type { OwnerSessionContext, OwnerSessionScope } from "./owner-session-assertion.ts"
import {
  evaluateShadowcoreConfig,
  type ShadowcoreConfigEvaluation,
  type ShadowcoreConfigEnvironment,
  type ShadowcorePortalValues,
} from "./shadowcore-config.ts"
import { readPortalShadowcoreConfig } from "./shadowcore-config-store.ts"
import {
  COMMAND_CENTRE_COMMANDS_PATH,
  COMMAND_CENTRE_OWNER_SCOPE,
  COMMAND_CENTRE_STATUS_PATH,
  callShadowcoreCommandCentre,
  type ClientOptions,
  type ShadowcoreEndpointResult,
} from "./shadowcore-client.ts"

/**
 * WHITE HACKER adapter for the SHADOWCORE Command Centre contract.
 *
 * Aligned with SHADOWCORE PR #14 (Fx1cryptos/shadow-core commit 4d2c19d,
 * `server/commandCentre.ts` and `docs/command-centre.md`). SHADOWCORE rejects
 * any request field outside its allowlist (`accountId`, `deviceId`,
 * `deviceToken`, plus `command` for commands) and does not echo a version,
 * request id, command id or timestamp. This adapter therefore sends exactly
 * those fields and validates the exact response shapes below. Anything else is
 * reported as `contract_mismatch` and never interpreted as success.
 *
 * The adapter stays disabled unless SHADOWCORE_COMMAND_CENTRE_ENABLED=true is
 * configured together with a usable signed service channel and FX1 device
 * credential. Owner authentication stays in WHITE HACKER; SHADOWCORE HEART
 * independently verifies the signed FX1-OWNER-SESSION-V1 assertion carried on
 * every request.
 *
 * See docs/SHADOWCORE_COMMAND_CENTRE_CONTRACT.md.
 */

if (typeof window !== "undefined") {
  throw new Error("The SHADOWCORE Command Centre adapter is server-only.")
}

export const SHADOWCORE_COMMAND_CENTRE_ENABLED = "SHADOWCORE_COMMAND_CENTRE_ENABLED"
export const SHADOWCORE_COMMAND_CENTRE_VERSION = "FX1-COMMAND-CENTRE-V1"
export const COMMAND_CENTRE_SCOPE: OwnerSessionScope = COMMAND_CENTRE_OWNER_SCOPE
export const COMMAND_CENTRE_STATUS_PERMISSION = "service:status:read" as const

export const COMMAND_CENTRE_COMMANDS = ["verify-device"] as const
export type CommandCentreCommand = (typeof COMMAND_CENTRE_COMMANDS)[number]

/** Source reference the adapter is aligned against. Not a live staging result. */
export const SHADOWCORE_COMMAND_CENTRE_PR = {
  repository: "Fx1cryptos/shadow-core",
  pullRequest: 14,
  commit: "4d2c19d4833c3786f6a5c004acfb1bc5bb4f5714",
  sources: ["server/commandCentre.ts", "docs/command-centre.md"],
} as const

export const COMMAND_CENTRE_PHYSICAL_CONNECTIVITY = "not_verified" as const
export const COMMAND_CENTRE_PHYSICAL_CONNECTIVITY_NOTE =
  "Device credential and HEART verification do not establish physical device connectivity. A device must complete an authorized device connection before it can be shown as online."

export const COMMAND_CENTRE_HEALTH_VALUES = [
  "available",
  "unavailable",
  "not_configured",
  "disabled",
  "unverified",
] as const
export type CommandCentreHealthValue = (typeof COMMAND_CENTRE_HEALTH_VALUES)[number]

const OVERALL_VALUES = ["ready", "degraded"] as const
const UNVERIFIED_COMPONENTS = ["ear", "eyes", "mouth", "sentinel"] as const
const STATUS_RESPONSE_KEYS = [
  "overall",
  "mind",
  "brain",
  "providers",
  "heart",
  "device",
  "whiteHacker",
  "ear",
  "eyes",
  "mouth",
  "sentinel",
  "recent",
] as const
const COMMAND_RESPONSE_KEYS = ["command", "verified"] as const
const DEVICE_RESPONSE_KEYS = ["enrolled", "authorized"] as const
const RECENT_EVENT_KEYS = ["timestamp", "action", "outcome"] as const

const TARGET_DEVICE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
const PROVIDER_KEY_PATTERN = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/
const RECENT_ACTION_PATTERN = /^[A-Za-z0-9:_.-]{1,80}$/
// SHADOWCORE audit outcomes include allowed, denied, success, error, conflict,
// duplicate, invalid and unavailable; validate the token shape, not a closed list.
const RECENT_OUTCOME_PATTERN = /^[a-z][a-z0-9_:-]{0,31}$/
const MAX_PROVIDERS = 32
const MAX_RECENT_EVENTS = 10

export function isCommandCentreCommand(value: unknown): value is CommandCentreCommand {
  return typeof value === "string" && (COMMAND_CENTRE_COMMANDS as readonly string[]).includes(value)
}

export const COMMAND_CENTRE_CONTRACT = {
  version: SHADOWCORE_COMMAND_CENTRE_VERSION,
  status: "aligned_with_shadowcore_pr14",
  verifiedAgainstShadowcore: true,
  verificationMethod: "source_and_fixture_alignment",
  liveBackendVerified: false,
  shadowcore: SHADOWCORE_COMMAND_CENTRE_PR,
  endpoints: {
    status: { method: "POST", path: COMMAND_CENTRE_STATUS_PATH, rateLimitPerMinute: 30 },
    commands: { method: "POST", path: COMMAND_CENTRE_COMMANDS_PATH, rateLimitPerMinute: 5 },
  },
  authorizedCommands: [...COMMAND_CENTRE_COMMANDS],
  ownerScope: COMMAND_CENTRE_SCOPE,
  statusPermission: COMMAND_CENTRE_STATUS_PERMISSION,
  enableVariable: SHADOWCORE_COMMAND_CENTRE_ENABLED,
  physicalConnectivity: COMMAND_CENTRE_PHYSICAL_CONNECTIVITY,
  note: "Aligned with the SHADOWCORE PR #14 request and response schema (commit 4d2c19d). SHADOWCORE rejects request fields outside its allowlist and returns no version, request id, command id or timestamp echo, so the adapter sends only the SHADOWCORE fields and generates its own commandId for WHITE HACKER audit correlation. The adapter remains disabled by default and is verified against source-aligned fixtures, not a live staging backend.",
} as const

export type CommandCentreEnvironment = ShadowcoreConfigEnvironment & {
  SHADOWCORE_COMMAND_CENTRE_ENABLED?: string
}

export type CommandCentreReadinessState = "disabled" | "not_configured" | "configuration_error" | "ready"

export type CommandCentreReadiness = {
  enabled: boolean
  state: CommandCentreReadinessState
  serviceChannel: { configured: boolean; anyPresent: boolean }
  deviceCredential: { configured: boolean; valid: boolean; anyPresent: boolean }
  missing: Array<"service_channel" | "device_credentials">
}

export type CommandCentreResolution = {
  env: CommandCentreEnvironment
  portal: ShadowcorePortalValues
  evaluation: ShadowcoreConfigEvaluation
  readiness: CommandCentreReadiness
}

/**
 * Pure readiness evaluation. Reports presence and validity per group only;
 * secret values (private key, device token) are never included.
 */
export function evaluateCommandCentreReadiness(
  env: CommandCentreEnvironment = process.env,
  portal: ShadowcorePortalValues = {},
): { readiness: CommandCentreReadiness; evaluation: ShadowcoreConfigEvaluation } {
  const evaluation = evaluateShadowcoreConfig(env, portal)
  const enabled = env[SHADOWCORE_COMMAND_CENTRE_ENABLED]?.trim().toLowerCase() === "true"
  const serviceConfigured = evaluation.serviceChannel.configured
  const deviceChecks = evaluation.checks.filter((check) => check.field === "deviceId" || check.field === "deviceToken")
  const deviceAnyPresent = deviceChecks.some((check) => check.present)
  const deviceValid = Boolean(evaluation.resolved.deviceId && evaluation.resolved.deviceToken)
  const missing: CommandCentreReadiness["missing"] = []
  if (!serviceConfigured) missing.push("service_channel")
  if (!deviceValid) missing.push("device_credentials")

  let state: CommandCentreReadinessState
  if (!enabled) state = "disabled"
  else if (!serviceConfigured) state = evaluation.serviceChannel.anyPresent ? "configuration_error" : "not_configured"
  else if (!deviceValid) state = deviceAnyPresent ? "configuration_error" : "not_configured"
  else state = "ready"

  return {
    readiness: {
      enabled,
      state,
      serviceChannel: {
        configured: serviceConfigured,
        anyPresent: evaluation.serviceChannel.anyPresent,
      },
      deviceCredential: {
        configured: deviceAnyPresent,
        valid: deviceValid,
        anyPresent: deviceAnyPresent,
      },
      missing,
    },
    evaluation,
  }
}

/** Resolves environment (authoritative) plus portal-stored values for the adapter. */
export async function resolveCommandCentre(options: ClientOptions = {}): Promise<CommandCentreResolution> {
  const env = (options.env ?? process.env) as CommandCentreEnvironment
  let portal: ShadowcorePortalValues | undefined = options.portalConfig
  if (!portal && !options.env) {
    const stored = await readPortalShadowcoreConfig(env).catch(() => null)
    portal = stored?.values ?? {}
  }
  const resolvedPortal = portal ?? {}
  const { readiness, evaluation } = evaluateCommandCentreReadiness(env, resolvedPortal)
  return { env, portal: resolvedPortal, evaluation, readiness }
}

export type CommandCentreEndpointFailure =
  | { state: "disabled" }
  | { state: "not_configured" }
  | { state: "configuration_error" }
  | { state: "authentication_failed" }
  | { state: "permission_denied" }
  | { state: "endpoint_not_found" }
  | { state: "invalid_request" }
  | { state: "rate_limited" }
  | { state: "request_rejected"; status: number }
  | { state: "upstream_error"; status: number }
  | { state: "service_unavailable"; reason: "network_failure" | "timeout" | "http_503" }
  | { state: "contract_mismatch" }
  | { state: "unsupported_command" }
  | { state: "invalid_target" }

export const COMMAND_CENTRE_FAILURE_STATUS: Record<CommandCentreEndpointFailure["state"], number> = {
  disabled: 503,
  not_configured: 503,
  configuration_error: 503,
  authentication_failed: 502,
  permission_denied: 403,
  endpoint_not_found: 502,
  invalid_request: 400,
  rate_limited: 429,
  request_rejected: 502,
  upstream_error: 502,
  service_unavailable: 503,
  contract_mismatch: 502,
  unsupported_command: 400,
  invalid_target: 400,
}

export const COMMAND_CENTRE_FAILURE_MESSAGE: Record<CommandCentreEndpointFailure["state"], string> = {
  disabled: "SHADOWCORE Command Centre integration is disabled on this deployment.",
  not_configured: "SHADOWCORE Command Centre integration is not configured.",
  configuration_error: "SHADOWCORE Command Centre configuration is invalid.",
  authentication_failed: "SHADOWCORE rejected the WHITE HACKER service identity or device credential.",
  permission_denied: "SHADOWCORE denied the Command Centre permission.",
  endpoint_not_found: "SHADOWCORE does not expose the Command Centre contract on this deployment.",
  invalid_request: "SHADOWCORE rejected the Command Centre request as invalid.",
  rate_limited: "SHADOWCORE Command Centre is rate limited.",
  request_rejected: "SHADOWCORE rejected the Command Centre request.",
  upstream_error: "SHADOWCORE Command Centre returned a server error.",
  service_unavailable: "SHADOWCORE Command Centre is unavailable.",
  contract_mismatch: "SHADOWCORE Command Centre returned a response that does not match its PR #14 contract.",
  unsupported_command: "Unsupported Command Centre command.",
  invalid_target: "Invalid target device identifier.",
}

export type CommandCentreRecentEvent = {
  timestamp: string
  action: string
  outcome: string
}

export type CommandCentreDeviceVerification = {
  shadowcoreHeartAuthorization: "authorized"
  deviceCredentialVerification: "verified"
  physicalConnectivity: typeof COMMAND_CENTRE_PHYSICAL_CONNECTIVITY
}

export type CommandCentreStatusResult =
  | CommandCentreEndpointFailure
  | {
      state: "verified"
      overall: (typeof OVERALL_VALUES)[number]
      mind: CommandCentreHealthValue
      brain: CommandCentreHealthValue
      providers: Record<string, CommandCentreHealthValue>
      heart: "authorized"
      whiteHacker: "authenticated"
      components: { ear: "unverified"; eyes: "unverified"; mouth: "unverified"; sentinel: "unverified" }
      device: { enrolled: true; authorized: true }
      recent: CommandCentreRecentEvent[]
      verification: CommandCentreDeviceVerification
    }

export type CommandCentreCommandResult =
  | CommandCentreEndpointFailure
  | {
      state: "accepted"
      command: CommandCentreCommand
      verified: true
      verification: CommandCentreDeviceVerification
    }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function hasExactKeys(record: Record<string, unknown>, keys: readonly string[]): boolean {
  const actual = Object.keys(record)
  if (actual.length !== keys.length) return false
  return keys.every((key) => Object.prototype.hasOwnProperty.call(record, key))
}

function isHealthValue(value: unknown): value is CommandCentreHealthValue {
  return typeof value === "string" && (COMMAND_CENTRE_HEALTH_VALUES as readonly string[]).includes(value)
}

function mapEndpointResult(result: ShadowcoreEndpointResult): CommandCentreEndpointFailure | null {
  switch (result.state) {
    case "response": return null
    case "not_configured": return { state: "not_configured" }
    case "configuration_error": return { state: "configuration_error" }
    case "authentication_failed": return { state: "authentication_failed" }
    case "permission_denied": return { state: "permission_denied" }
    case "invalid_request": return { state: "invalid_request" }
    case "endpoint_not_found": return { state: "endpoint_not_found" }
    case "rate_limited": return { state: "rate_limited" }
    case "request_rejected":
      // SHADOWCORE answers 426 when the configured origin is not HTTPS: a deployment configuration problem.
      if (result.status === 426) return { state: "configuration_error" }
      return { state: "request_rejected", status: result.status }
    case "upstream_error": return { state: "upstream_error", status: result.status }
    case "service_unavailable": return { state: "service_unavailable", reason: result.reason }
    case "protocol_error": return { state: "contract_mismatch" }
    default: return { state: "contract_mismatch" }
  }
}

function parseRecentEvent(value: unknown): CommandCentreRecentEvent | null {
  if (!isRecord(value) || !hasExactKeys(value, RECENT_EVENT_KEYS)) return null
  const { timestamp, action, outcome } = value
  if (typeof timestamp !== "string" || timestamp.length > 64) return null
  const parsed = Date.parse(timestamp)
  if (!Number.isFinite(parsed)) return null
  if (typeof action !== "string" || !RECENT_ACTION_PATTERN.test(action)) return null
  if (typeof outcome !== "string" || !RECENT_OUTCOME_PATTERN.test(outcome)) return null
  return {
    timestamp: new Date(parsed).toISOString(),
    action,
    outcome,
  }
}

/**
 * Strict validation of the SHADOWCORE PR #14 `command-centre/status` response.
 * The exact field set is required; a response that carries the legacy
 * provisional shape (version/requestId/status/commands/checkedAt) is rejected.
 */
function parseStatusResponse(payload: unknown): CommandCentreStatusResult {
  if (!isRecord(payload) || !hasExactKeys(payload, STATUS_RESPONSE_KEYS)) return { state: "contract_mismatch" }
  if (typeof payload.overall !== "string" || !(OVERALL_VALUES as readonly string[]).includes(payload.overall)) {
    return { state: "contract_mismatch" }
  }
  if (!isHealthValue(payload.mind) || !isHealthValue(payload.brain)) return { state: "contract_mismatch" }
  if (payload.heart !== "authorized" || payload.whiteHacker !== "authenticated") return { state: "contract_mismatch" }

  if (!isRecord(payload.providers)) return { state: "contract_mismatch" }
  const providerEntries = Object.entries(payload.providers)
  if (providerEntries.length > MAX_PROVIDERS) return { state: "contract_mismatch" }
  const providers: Record<string, CommandCentreHealthValue> = {}
  for (const [key, value] of providerEntries) {
    if (!PROVIDER_KEY_PATTERN.test(key) || !isHealthValue(value)) return { state: "contract_mismatch" }
    providers[key] = value
  }

  if (!isRecord(payload.device) || !hasExactKeys(payload.device, DEVICE_RESPONSE_KEYS)) {
    return { state: "contract_mismatch" }
  }
  if (payload.device.enrolled !== true || payload.device.authorized !== true) return { state: "contract_mismatch" }

  for (const component of UNVERIFIED_COMPONENTS) {
    if (payload[component] !== "unverified") return { state: "contract_mismatch" }
  }

  if (!Array.isArray(payload.recent) || payload.recent.length > MAX_RECENT_EVENTS) {
    return { state: "contract_mismatch" }
  }
  const recent: CommandCentreRecentEvent[] = []
  for (const entry of payload.recent) {
    const parsed = parseRecentEvent(entry)
    if (!parsed) return { state: "contract_mismatch" }
    recent.push(parsed)
  }

  return {
    state: "verified",
    overall: payload.overall as (typeof OVERALL_VALUES)[number],
    mind: payload.mind,
    brain: payload.brain,
    providers,
    heart: "authorized",
    whiteHacker: "authenticated",
    components: { ear: "unverified", eyes: "unverified", mouth: "unverified", sentinel: "unverified" },
    device: { enrolled: true, authorized: true },
    recent,
    verification: {
      shadowcoreHeartAuthorization: "authorized",
      deviceCredentialVerification: "verified",
      physicalConnectivity: COMMAND_CENTRE_PHYSICAL_CONNECTIVITY,
    },
  }
}

/**
 * Strict validation of the SHADOWCORE PR #14 `command-centre/commands`
 * response: exactly `{ command: "verify-device", verified: true }`. The
 * command only verifies the calling WHITE HACKER deployment credential; it does
 * not establish physical connectivity of any device.
 */
function parseCommandResponse(payload: unknown, expected: CommandCentreCommand): CommandCentreCommandResult {
  if (!isRecord(payload) || !hasExactKeys(payload, COMMAND_RESPONSE_KEYS)) return { state: "contract_mismatch" }
  if (payload.command !== expected || payload.verified !== true) return { state: "contract_mismatch" }
  return {
    state: "accepted",
    command: expected,
    verified: true,
    verification: {
      shadowcoreHeartAuthorization: "authorized",
      deviceCredentialVerification: "verified",
      physicalConnectivity: COMMAND_CENTRE_PHYSICAL_CONNECTIVITY,
    },
  }
}

/**
 * Signed Command Centre status probe. Returns a failure state without sending
 * anything when the integration is disabled or not fully configured, or when
 * no verified owner session is supplied. Every field returned to callers is
 * allowlisted; SHADOWCORE's exact PR #14 response shape is required.
 */
export async function fetchCommandCentreStatus(options: ClientOptions = {}): Promise<CommandCentreStatusResult> {
  const resolved = await resolveCommandCentre(options)
  if (resolved.readiness.state !== "ready") return { state: resolved.readiness.state }
  if (!options.ownerSession) return { state: "configuration_error" }
  const deviceToken = resolved.evaluation.resolved.deviceToken
  if (!deviceToken) return { state: "configuration_error" }

  const result = await callShadowcoreCommandCentre(
    "status",
    {
      accountId: options.ownerSession.accountId,
      deviceId: options.ownerSession.deviceId,
      deviceToken,
    },
    { ...options, env: resolved.env, portalConfig: resolved.portal },
  )
  if (result.state !== "response") return mapEndpointResult(result) ?? { state: "contract_mismatch" }
  return parseStatusResponse(result.payload)
}

export type SendCommandCentreCommandInput = {
  command: unknown
  targetDeviceId: unknown
  ownerSession?: OwnerSessionContext
}

/**
 * Sends the single allowlisted Command Centre command (`verify-device`). The
 * FX1 device token stays in the server-to-server request body and is never
 * part of a return value. The body contains only the fields SHADOWCORE PR #14
 * accepts; `targetDeviceId` is used for the WHITE HACKER account-scoped check
 * and is not transmitted because SHADOWCORE rejects unknown fields.
 */
export async function sendCommandCentreCommand(
  input: SendCommandCentreCommandInput,
  options: ClientOptions = {},
): Promise<CommandCentreCommandResult> {
  if (!isCommandCentreCommand(input.command)) return { state: "unsupported_command" }
  if (typeof input.targetDeviceId !== "string" || !TARGET_DEVICE_ID_PATTERN.test(input.targetDeviceId)) {
    return { state: "invalid_target" }
  }
  const resolved = await resolveCommandCentre(options)
  if (resolved.readiness.state !== "ready") return { state: resolved.readiness.state }
  const ownerSession = input.ownerSession
  if (!ownerSession) return { state: "configuration_error" }
  const deviceToken = resolved.evaluation.resolved.deviceToken
  if (!deviceToken) return { state: "configuration_error" }

  const result = await callShadowcoreCommandCentre(
    "commands",
    {
      accountId: ownerSession.accountId,
      deviceId: ownerSession.deviceId,
      deviceToken,
      command: input.command,
    },
    { ...options, ownerSession, env: resolved.env, portalConfig: resolved.portal },
  )
  if (result.state !== "response") return mapEndpointResult(result) ?? { state: "contract_mismatch" }
  return parseCommandResponse(result.payload, input.command)
}

export type CommandCentreTargetDevice = {
  id: string
  ownerEmail: string
  status: string
  revokedAt: string | null
}

export type CommandCentreTargetDenialCode =
  | "device_not_found"
  | "cross_account"
  | "device_revoked"
  | "device_not_authorized"

export type CommandCentreTargetAuthorization =
  | { allowed: true; deviceId: string }
  | { allowed: false; code: CommandCentreTargetDenialCode; reason: string }

/**
 * Account-scoped target check applied before the command is signed and again
 * after SHADOWCORE answers. The target must belong to the verified owner
 * account, be owner-authorized and not revoked.
 */
export function evaluateCommandCentreTarget(input: {
  ownerEmail: string
  device: CommandCentreTargetDevice | null | undefined
}): CommandCentreTargetAuthorization {
  const { ownerEmail, device } = input
  if (!device) {
    return { allowed: false, code: "device_not_found", reason: "Device not found in this owner's registry." }
  }
  if (device.ownerEmail.trim().toLowerCase() !== ownerEmail.trim().toLowerCase()) {
    return { allowed: false, code: "cross_account", reason: "This device belongs to a different owner account." }
  }
  if (device.status === "revoked" || device.revokedAt !== null) {
    return { allowed: false, code: "device_revoked", reason: "This device has been revoked by the owner." }
  }
  if (device.status !== "authorized") {
    return { allowed: false, code: "device_not_authorized", reason: "The owner has not authorized this device." }
  }
  return { allowed: true, deviceId: device.id }
}
