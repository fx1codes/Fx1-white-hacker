import { randomUUID } from "node:crypto"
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
 * Aligned with the explicit `FX1-COMMAND-CENTRE-V1` envelope implemented in
 * Fx1cryptos/shadow-core PR #14 (`server/commandCentre.ts`,
 * `docs/command-centre.md`, `docs/production.md` at commit
 * 71822210e867a0162bb809c8c42b929818ec1124).
 *
 * SHADOWCORE accepts two request envelopes and never interchanges their
 * responses:
 *  - explicit V1: `version` + `requestId` (status) or `version` + `commandId` +
 *    `targetDeviceId` (commands). This is the only envelope that authorizes and
 *    reports a selected target device.
 *  - legacy deployment-only (no `version`): confirms only the calling
 *    deployment credential and never transmits or inspects a target device.
 *
 * The adapter always sends the complete V1 envelope (including
 * `targetDeviceId`) and validates the V1 echo, `outcome` and `verified` flag.
 * A legacy response shape, a partial V1 envelope or any field outside the
 * canonical allowlist is reported as `contract_mismatch` and never interpreted
 * as success. The adapter stays disabled unless
 * SHADOWCORE_COMMAND_CENTRE_ENABLED=true is configured together with a usable
 * signed service channel and FX1 device credential. Owner authentication stays
 * in WHITE HACKER; SHADOWCORE HEART independently resolves the target
 * workstation against its own grants and enrollments.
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
  commit: "71822210e867a0162bb809c8c42b929818ec1124",
  sources: ["server/commandCentre.ts", "docs/command-centre.md", "docs/production.md"],
} as const

export const COMMAND_CENTRE_PHYSICAL_CONNECTIVITY = "not_verified" as const
export const COMMAND_CENTRE_PHYSICAL_CONNECTIVITY_NOTE =
  "Target binding and credential verification do not establish physical device connectivity. A device must complete an authorized device connection before it can be shown as online."
export const COMMAND_CENTRE_TARGET_REJECTED_MESSAGE =
  "SHADOWCORE HEART rejected the selected target device authorization."

export const COMMAND_CENTRE_STATUS_VALUES = ["available", "degraded"] as const
export type CommandCentreStatusValue = (typeof COMMAND_CENTRE_STATUS_VALUES)[number]
export const COMMAND_CENTRE_OUTCOMES = ["verified", "rejected"] as const
export type CommandCentreOutcome = (typeof COMMAND_CENTRE_OUTCOMES)[number]

// Canonical SHADOWCORE PR #14 request rules (server/learning.ts UUID_PATTERN).
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const UTC_ISO_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const MAX_REASON_LENGTH = 200

const STATUS_RESPONSE_KEYS = ["version", "requestId", "status", "commands", "checkedAt"] as const
const COMMAND_RESPONSE_KEYS = [
  "version",
  "commandId",
  "command",
  "verified",
  "outcome",
  "reason",
  "checkedAt",
] as const

export function isCommandCentreCommand(value: unknown): value is CommandCentreCommand {
  return typeof value === "string" && (COMMAND_CENTRE_COMMANDS as readonly string[]).includes(value)
}

function isUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_PATTERN.test(value)
}

export const COMMAND_CENTRE_CONTRACT = {
  version: SHADOWCORE_COMMAND_CENTRE_VERSION,
  status: "aligned_with_shadowcore_pr14",
  verifiedAgainstShadowcore: true,
  verificationMethod: "source_and_fixture_alignment",
  liveBackendVerified: false,
  shadowcore: SHADOWCORE_COMMAND_CENTRE_PR,
  requestEnvelope: "explicit_v1",
  legacyEnvelopeSent: false,
  legacyResponseAccepted: false,
  targetDeviceIdTransmitted: true,
  endpoints: {
    status: { method: "POST", path: COMMAND_CENTRE_STATUS_PATH, rateLimitPerMinute: 30 },
    commands: { method: "POST", path: COMMAND_CENTRE_COMMANDS_PATH, rateLimitPerMinute: 5 },
  },
  authorizedCommands: [...COMMAND_CENTRE_COMMANDS],
  ownerScope: COMMAND_CENTRE_SCOPE,
  statusPermission: COMMAND_CENTRE_STATUS_PERMISSION,
  enableVariable: SHADOWCORE_COMMAND_CENTRE_ENABLED,
  physicalConnectivity: COMMAND_CENTRE_PHYSICAL_CONNECTIVITY,
  note: "Aligned with the SHADOWCORE PR #14 explicit FX1-COMMAND-CENTRE-V1 envelope (commit 7182221). Status sends version/requestId/accountId/deviceId/deviceToken; commands send version/commandId/command/accountId/deviceId/deviceToken/targetDeviceId, where targetDeviceId is the selected WHITE HACKER workstation UUID. SHADOWCORE echoes and validates IDs and reports outcome/verified for the target binding. The legacy deployment-only envelope is never sent and legacy response shapes are rejected. The adapter remains disabled by default and is verified against source-aligned fixtures, not a live staging backend.",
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

/**
 * Status probe verification facts. `deploymentCredentialVerification` refers
 * only to the WHITE HACKER deployment credential; the status route never
 * authorizes or reports a selected target device.
 */
export type CommandCentreStatusVerification = {
  shadowcoreHeartAuthorization: "authorized"
  deploymentCredentialVerification: "verified"
  physicalConnectivity: typeof COMMAND_CENTRE_PHYSICAL_CONNECTIVITY
}

export type CommandCentreDeviceVerification = CommandCentreStatusVerification & {
  targetDeviceVerification: "verified"
}

export type CommandCentreStatusResult =
  | CommandCentreEndpointFailure
  | {
      state: "verified"
      version: typeof SHADOWCORE_COMMAND_CENTRE_VERSION
      requestId: string
      status: CommandCentreStatusValue
      commands: CommandCentreCommand[]
      checkedAt: string
      verification: CommandCentreStatusVerification
    }

/**
 * Command result. `accepted` is returned only when SHADOWCORE answers
 * `outcome: "verified"` and `verified: true` for the selected `targetDeviceId`.
 * `target_rejected` is a completed SHADOWCORE rejection (`outcome: "rejected"`,
 * `verified: false`) and is never treated as an accepted verification.
 */
export type CommandCentreCommandResult =
  | CommandCentreEndpointFailure
  | {
      state: "accepted"
      version: typeof SHADOWCORE_COMMAND_CENTRE_VERSION
      commandId: string
      command: CommandCentreCommand
      outcome: "verified"
      verified: true
      reason: string
      checkedAt: string
      verification: CommandCentreDeviceVerification
    }
  | {
      state: "target_rejected"
      version: typeof SHADOWCORE_COMMAND_CENTRE_VERSION
      commandId: string
      command: CommandCentreCommand
      outcome: "rejected"
      verified: false
      reason: string
      checkedAt: string
    }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function hasExactKeys(record: Record<string, unknown>, keys: readonly string[]): boolean {
  const actual = Object.keys(record)
  if (actual.length !== keys.length) return false
  return keys.every((key) => Object.prototype.hasOwnProperty.call(record, key))
}

function isUtcIsoTimestamp(value: unknown): value is string {
  if (typeof value !== "string" || !UTC_ISO_PATTERN.test(value)) return false
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value
}

function sanitizeReason(value: unknown): string | null {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_REASON_LENGTH) return null
  if (/[\u0000-\u001f\u007f]/.test(value)) return null
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : null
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

/**
 * Strict validation of the SHADOWCORE PR #14 explicit V1 `command-centre/status`
 * response: exactly `{ version, requestId, status, commands, checkedAt }`.
 * `requestId` must echo the request, `commands` must be exactly
 * `["verify-device"]` and `checkedAt` must be a UTC ISO timestamp. The legacy
 * deployment-only snapshot shape is rejected as `contract_mismatch`.
 */
function parseStatusResponse(payload: unknown, requestId: string): CommandCentreStatusResult {
  if (!isRecord(payload) || !hasExactKeys(payload, STATUS_RESPONSE_KEYS)) return { state: "contract_mismatch" }
  if (payload.version !== SHADOWCORE_COMMAND_CENTRE_VERSION) return { state: "contract_mismatch" }
  if (payload.requestId !== requestId) return { state: "contract_mismatch" }
  if (
    typeof payload.status !== "string" ||
    !(COMMAND_CENTRE_STATUS_VALUES as readonly string[]).includes(payload.status)
  ) {
    return { state: "contract_mismatch" }
  }
  if (!Array.isArray(payload.commands) || payload.commands.length !== COMMAND_CENTRE_COMMANDS.length) {
    return { state: "contract_mismatch" }
  }
  if (!payload.commands.every((entry, index) => entry === COMMAND_CENTRE_COMMANDS[index])) {
    return { state: "contract_mismatch" }
  }
  if (!isUtcIsoTimestamp(payload.checkedAt)) return { state: "contract_mismatch" }
  return {
    state: "verified",
    version: SHADOWCORE_COMMAND_CENTRE_VERSION,
    requestId,
    status: payload.status as CommandCentreStatusValue,
    commands: [...COMMAND_CENTRE_COMMANDS],
    checkedAt: payload.checkedAt,
    verification: {
      shadowcoreHeartAuthorization: "authorized",
      deploymentCredentialVerification: "verified",
      physicalConnectivity: COMMAND_CENTRE_PHYSICAL_CONNECTIVITY,
    },
  }
}

/**
 * Strict validation of the SHADOWCORE PR #14 explicit V1 `command-centre/commands`
 * response: exactly `{ version, commandId, command, verified, outcome, reason,
 * checkedAt }`. `commandId` and `command` must echo the request, `outcome`
 * must agree with `verified`, and only `verified: true` with
 * `outcome: "verified"` yields `accepted`. `verified` reflects SHADOWCORE
 * HEART's target binding for the transmitted `targetDeviceId` — not proof of
 * the calling deployment credential alone. The legacy `{ command, verified }`
 * shape is rejected as `contract_mismatch`.
 */
function parseCommandResponse(
  payload: unknown,
  expected: { commandId: string; command: CommandCentreCommand },
): CommandCentreCommandResult {
  if (!isRecord(payload) || !hasExactKeys(payload, COMMAND_RESPONSE_KEYS)) return { state: "contract_mismatch" }
  if (payload.version !== SHADOWCORE_COMMAND_CENTRE_VERSION) return { state: "contract_mismatch" }
  if (payload.commandId !== expected.commandId) return { state: "contract_mismatch" }
  if (payload.command !== expected.command) return { state: "contract_mismatch" }
  const verified = payload.verified
  if (typeof verified !== "boolean") return { state: "contract_mismatch" }
  const outcome = payload.outcome
  if (typeof outcome !== "string" || !(COMMAND_CENTRE_OUTCOMES as readonly string[]).includes(outcome)) {
    return { state: "contract_mismatch" }
  }
  if ((outcome === "verified") !== verified) return { state: "contract_mismatch" }
  const reason = sanitizeReason(payload.reason)
  if (!reason) return { state: "contract_mismatch" }
  if (!isUtcIsoTimestamp(payload.checkedAt)) return { state: "contract_mismatch" }

  const base = {
    version: SHADOWCORE_COMMAND_CENTRE_VERSION,
    commandId: expected.commandId,
    command: expected.command,
    reason,
    checkedAt: payload.checkedAt,
  } as const
  if (!verified) {
    return {
      ...base,
      state: "target_rejected",
      outcome: "rejected",
      verified: false,
    }
  }
  return {
    ...base,
    state: "accepted",
    outcome: "verified",
    verified: true,
    verification: {
      shadowcoreHeartAuthorization: "authorized",
      deploymentCredentialVerification: "verified",
      targetDeviceVerification: "verified",
      physicalConnectivity: COMMAND_CENTRE_PHYSICAL_CONNECTIVITY,
    },
  }
}

/**
 * Signed Command Centre status probe. Returns a failure state without sending
 * anything when the integration is disabled or not fully configured, or when
 * no verified owner session is supplied. Every field returned to callers is
 * allowlisted; the exact SHADOWCORE PR #14 V1 response shape is required.
 */
export async function fetchCommandCentreStatus(options: ClientOptions = {}): Promise<CommandCentreStatusResult> {
  const resolved = await resolveCommandCentre(options)
  if (resolved.readiness.state !== "ready") return { state: resolved.readiness.state }
  if (!options.ownerSession) return { state: "configuration_error" }
  const deviceToken = resolved.evaluation.resolved.deviceToken
  if (!deviceToken) return { state: "configuration_error" }

  const requestId = randomUUID()
  const payload: Record<"version" | "requestId" | "accountId" | "deviceId" | "deviceToken", string> = {
    version: SHADOWCORE_COMMAND_CENTRE_VERSION,
    requestId,
    accountId: options.ownerSession.accountId,
    deviceId: options.ownerSession.deviceId,
    deviceToken,
  }
  const result = await callShadowcoreCommandCentre(
    "status",
    payload,
    { ...options, env: resolved.env, portalConfig: resolved.portal },
  )
  if (result.state !== "response") return mapEndpointResult(result) ?? { state: "contract_mismatch" }
  return parseStatusResponse(result.payload, requestId)
}

export type SendCommandCentreCommandInput = {
  command: unknown
  /** Selected WHITE HACKER workstation UUID bound to an active SHADOWCORE grant. */
  targetDeviceId: unknown
  /** Local correlation ID echoed by SHADOWCORE; generated when omitted. */
  commandId?: unknown
  ownerSession?: OwnerSessionContext
}

/**
 * Sends the single allowlisted Command Centre command (`verify-device`) for a
 * selected target device using the explicit V1 envelope. The FX1 device token
 * (the deployment credential) stays in the server-to-server request body and is
 * never part of a return value. `targetDeviceId` is the selected WHITE HACKER
 * workstation UUID; SHADOWCORE HEART independently resolves that workstation
 * against its active grants and enrollments before answering.
 */
export async function sendCommandCentreCommand(
  input: SendCommandCentreCommandInput,
  options: ClientOptions = {},
): Promise<CommandCentreCommandResult> {
  if (!isCommandCentreCommand(input.command)) return { state: "unsupported_command" }
  const targetDeviceId = input.targetDeviceId
  if (!isUuid(targetDeviceId)) return { state: "invalid_target" }
  const commandId = input.commandId === undefined ? randomUUID() : input.commandId
  if (!isUuid(commandId)) return { state: "configuration_error" }
  const resolved = await resolveCommandCentre(options)
  if (resolved.readiness.state !== "ready") return { state: resolved.readiness.state }
  const ownerSession = input.ownerSession
  if (!ownerSession) return { state: "configuration_error" }
  const deviceToken = resolved.evaluation.resolved.deviceToken
  if (!deviceToken) return { state: "configuration_error" }

  const payload: Record<
    "version" | "commandId" | "command" | "accountId" | "deviceId" | "deviceToken" | "targetDeviceId",
    string
  > = {
    version: SHADOWCORE_COMMAND_CENTRE_VERSION,
    commandId,
    command: input.command,
    accountId: ownerSession.accountId,
    deviceId: ownerSession.deviceId,
    deviceToken,
    targetDeviceId,
  }
  const result = await callShadowcoreCommandCentre(
    "commands",
    payload,
    { ...options, ownerSession, env: resolved.env, portalConfig: resolved.portal },
  )
  if (result.state !== "response") return mapEndpointResult(result) ?? { state: "contract_mismatch" }
  return parseCommandResponse(result.payload, { commandId, command: input.command })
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
 * account, be owner-authorized and not revoked. This is a WHITE HACKER
 * precondition only; SHADOWCORE HEART independently verifies the target
 * binding through the explicit V1 envelope.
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
