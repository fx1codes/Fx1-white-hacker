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
 * WHITE HACKER adapter for the proposed SHADOWCORE Command Centre contract.
 *
 * The contract is UNVERIFIED: no SHADOWCORE branch, open pull request or
 * published document implements these endpoints yet. The adapter therefore
 * stays disabled unless SHADOWCORE_COMMAND_CENTRE_ENABLED=true is configured
 * together with a usable signed service channel and FX1 device credential,
 * and it validates every SHADOWCORE response strictly against the provisional
 * shapes below. Anything unexpected is reported as `contract_mismatch` and
 * never interpreted. Owner authentication stays in WHITE HACKER; SHADOWCORE
 * HEART remains responsible for independently verifying the signed
 * FX1-OWNER-SESSION-V1 assertion carried on every request.
 *
 * See docs/SHADOWCORE_COMMAND_CENTRE_CONTRACT.md.
 */

if (typeof window !== "undefined") {
  throw new Error("The SHADOWCORE Command Centre adapter is server-only.")
}

export const SHADOWCORE_COMMAND_CENTRE_ENABLED = "SHADOWCORE_COMMAND_CENTRE_ENABLED"
export const SHADOWCORE_COMMAND_CENTRE_VERSION = "FX1-COMMAND-CENTRE-V1"
export const COMMAND_CENTRE_SCOPE: OwnerSessionScope = COMMAND_CENTRE_OWNER_SCOPE

export const COMMAND_CENTRE_COMMANDS = ["verify-device"] as const
export type CommandCentreCommand = (typeof COMMAND_CENTRE_COMMANDS)[number]

export const COMMAND_CENTRE_STATUS_VALUES = ["available", "degraded", "unavailable"] as const
export type CommandCentreStatusValue = (typeof COMMAND_CENTRE_STATUS_VALUES)[number]

export const COMMAND_CENTRE_OUTCOMES = ["verified", "rejected", "pending"] as const
export type CommandCentreOutcome = (typeof COMMAND_CENTRE_OUTCOMES)[number]

const TARGET_DEVICE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
const MAX_REASON_LENGTH = 120

export function isCommandCentreCommand(value: unknown): value is CommandCentreCommand {
  return typeof value === "string" && (COMMAND_CENTRE_COMMANDS as readonly string[]).includes(value)
}

/**
 * Provisional contract descriptor surfaced to the owner portal and docs.
 * `verifiedAgainstShadowcore` stays false until SHADOWCORE publishes and
 * implements the endpoints documented in docs/SHADOWCORE_COMMAND_CENTRE_CONTRACT.md.
 */
export const COMMAND_CENTRE_CONTRACT = {
  version: SHADOWCORE_COMMAND_CENTRE_VERSION,
  status: "proposed_unverified",
  verifiedAgainstShadowcore: false,
  endpoints: {
    status: { method: "POST", path: COMMAND_CENTRE_STATUS_PATH },
    commands: { method: "POST", path: COMMAND_CENTRE_COMMANDS_PATH },
  },
  authorizedCommands: [...COMMAND_CENTRE_COMMANDS],
  ownerScope: COMMAND_CENTRE_SCOPE,
  enableVariable: SHADOWCORE_COMMAND_CENTRE_ENABLED,
  verificationNote: "SHADOWCORE has not implemented or documented these endpoints in any reviewed branch, open pull request or published contract. Request and response shapes are provisional, strictly validated, and the adapter is disabled by default.",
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

export type CommandCentreStatusResult =
  | CommandCentreEndpointFailure
  | {
      state: "verified"
      requestId: string
      status: CommandCentreStatusValue
      commands: CommandCentreCommand[]
      checkedAt: string | null
    }

export type CommandCentreCommandResult =
  | CommandCentreEndpointFailure
  | {
      state: "accepted"
      commandId: string
      command: CommandCentreCommand
      outcome: CommandCentreOutcome
      verified: boolean
      reason: string | null
      checkedAt: string | null
    }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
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
    case "request_rejected": return { state: "request_rejected", status: result.status }
    case "upstream_error": return { state: "upstream_error", status: result.status }
    case "service_unavailable": return { state: "service_unavailable", reason: result.reason }
    case "protocol_error": return { state: "contract_mismatch" }
    default: return { state: "contract_mismatch" }
  }
}

/** Optional timestamp: absent -> null; non-empty ISO string -> normalized ISO; anything else invalid (undefined). */
function normalizeIsoTimestamp(value: unknown): string | null | undefined {
  if (value === undefined || value === null) return null
  if (typeof value !== "string" || value.length > 64) return undefined
  const parsed = Date.parse(value)
  if (!Number.isFinite(parsed)) return undefined
  try {
    return new Date(parsed).toISOString()
  } catch {
    return undefined
  }
}

/** Bounded, control-character-free reason text. undefined means the field had an invalid type. */
function sanitizeReason(value: unknown): string | null | undefined {
  if (value === undefined || value === null) return null
  if (typeof value !== "string") return undefined
  const cleaned = value.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, MAX_REASON_LENGTH).trim()
  return cleaned.length > 0 ? cleaned : null
}

function parseStatusResponse(payload: unknown, requestId: string): CommandCentreStatusResult {
  if (!isRecord(payload)) return { state: "contract_mismatch" }
  if (payload.version !== SHADOWCORE_COMMAND_CENTRE_VERSION) return { state: "contract_mismatch" }
  if (payload.requestId !== requestId) return { state: "contract_mismatch" }
  if (typeof payload.status !== "string" || !(COMMAND_CENTRE_STATUS_VALUES as readonly string[]).includes(payload.status)) {
    return { state: "contract_mismatch" }
  }
  if (!Array.isArray(payload.commands) || !payload.commands.every((entry) => typeof entry === "string")) {
    return { state: "contract_mismatch" }
  }
  const checkedAt = normalizeIsoTimestamp(payload.checkedAt)
  if (checkedAt === undefined) return { state: "contract_mismatch" }
  const commands = [...new Set(payload.commands.filter(isCommandCentreCommand))]
  return {
    state: "verified",
    requestId,
    status: payload.status as CommandCentreStatusValue,
    commands,
    checkedAt,
  }
}

function parseCommandResponse(
  payload: unknown,
  expected: { commandId: string; command: CommandCentreCommand },
): CommandCentreCommandResult {
  if (!isRecord(payload)) return { state: "contract_mismatch" }
  if (payload.version !== SHADOWCORE_COMMAND_CENTRE_VERSION) return { state: "contract_mismatch" }
  if (payload.commandId !== expected.commandId) return { state: "contract_mismatch" }
  if (payload.command !== expected.command) return { state: "contract_mismatch" }
  if (typeof payload.outcome !== "string" || !(COMMAND_CENTRE_OUTCOMES as readonly string[]).includes(payload.outcome)) {
    return { state: "contract_mismatch" }
  }
  if (typeof payload.verified !== "boolean") return { state: "contract_mismatch" }
  const reason = sanitizeReason(payload.reason)
  if (reason === undefined) return { state: "contract_mismatch" }
  const checkedAt = normalizeIsoTimestamp(payload.checkedAt)
  if (checkedAt === undefined) return { state: "contract_mismatch" }
  return {
    state: "accepted",
    commandId: expected.commandId,
    command: expected.command,
    outcome: payload.outcome as CommandCentreOutcome,
    verified: payload.verified,
    reason,
    checkedAt,
  }
}

/**
 * Signed Command Centre status probe. Returns a failure state without sending
 * anything when the integration is disabled or not fully configured, or when
 * no verified owner session is supplied. Every field returned to callers is
 * allowlisted; unknown upstream fields are discarded.
 */
export async function fetchCommandCentreStatus(options: ClientOptions = {}): Promise<CommandCentreStatusResult> {
  const resolved = await resolveCommandCentre(options)
  if (resolved.readiness.state !== "ready") return { state: resolved.readiness.state }
  if (!options.ownerSession) return { state: "configuration_error" }
  const deviceToken = resolved.evaluation.resolved.deviceToken
  if (!deviceToken) return { state: "configuration_error" }

  const requestId = randomUUID()
  const result = await callShadowcoreCommandCentre(
    "status",
    {
      version: SHADOWCORE_COMMAND_CENTRE_VERSION,
      requestId,
      accountId: options.ownerSession.accountId,
      deviceId: options.ownerSession.deviceId,
      deviceToken,
    },
    { ...options, env: resolved.env, portalConfig: resolved.portal },
  )
  if (result.state !== "response") return mapEndpointResult(result) ?? { state: "contract_mismatch" }
  return parseStatusResponse(result.payload, requestId)
}

export type SendCommandCentreCommandInput = {
  command: unknown
  targetDeviceId: unknown
  ownerSession?: OwnerSessionContext
}

/**
 * Sends one allowlisted Command Centre command for an owner-authorized device.
 * The FX1 device token stays in the server-to-server request body; it is never
 * part of a return value. Only `verify-device` is permitted and any other
 * command is rejected before a request is signed.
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

  const commandId = randomUUID()
  const result = await callShadowcoreCommandCentre(
    "commands",
    {
      version: SHADOWCORE_COMMAND_CENTRE_VERSION,
      commandId,
      command: input.command,
      accountId: ownerSession.accountId,
      deviceId: ownerSession.deviceId,
      deviceToken,
      targetDeviceId: input.targetDeviceId,
    },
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
