import { NextRequest } from "next/server.js"
import {
  UUID_PATTERN,
  isSameOrigin,
  json,
  readJsonObject,
  requireFreshOwnerAuthorization,
  requireOwner,
} from "../../../../lib/api-helpers.ts"
import { getAdminSessionDetails, getAdminSessionToken } from "../../../../lib/admin-session.ts"
import { getFx1AccountId } from "../../../../lib/fx1-account.ts"
import { authorizeOwnerHeartAccess } from "../../../../lib/owner-heart-gate.ts"
import { recognizeOwner } from "../../../../lib/owner-identity.ts"
import { sessionStillAuthorized } from "../../../../lib/shadowcore-device-chain.ts"
import {
  COMMAND_CENTRE_COMMANDS,
  COMMAND_CENTRE_CONTRACT,
  COMMAND_CENTRE_SCOPE,
  SHADOWCORE_COMMAND_CENTRE_VERSION,
  evaluateCommandCentreTarget,
  fetchCommandCentreStatus,
  isCommandCentreCommand,
  resolveCommandCentre,
  sendCommandCentreCommand,
  type CommandCentreEndpointFailure,
  type CommandCentreStatusResult,
} from "../../../../lib/shadowcore-command-centre.ts"
import { getDeviceForOwner, recordAuditEvent, type DeviceRecord } from "../../../../lib/workstation-store.ts"

const FRESH_AUTH_PURPOSE = "command_centre:verify_device" as const

const FAILURE_STATUS: Record<CommandCentreEndpointFailure["state"], number> = {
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

const FAILURE_MESSAGE: Record<CommandCentreEndpointFailure["state"], string> = {
  disabled: "SHADOWCORE Command Centre integration is disabled on this deployment.",
  not_configured: "SHADOWCORE Command Centre integration is not configured.",
  configuration_error: "SHADOWCORE Command Centre configuration is invalid.",
  authentication_failed: "SHADOWCORE rejected the WHITE HACKER service identity.",
  permission_denied: "SHADOWCORE denied the Command Centre permission.",
  endpoint_not_found: "SHADOWCORE does not expose the Command Centre contract on this deployment.",
  invalid_request: "SHADOWCORE rejected the Command Centre request as invalid.",
  rate_limited: "SHADOWCORE Command Centre is rate limited.",
  request_rejected: "SHADOWCORE rejected the Command Centre request.",
  upstream_error: "SHADOWCORE Command Centre returned a server error.",
  service_unavailable: "SHADOWCORE Command Centre is unavailable.",
  contract_mismatch: "SHADOWCORE Command Centre returned a response that does not match the provisional contract.",
  unsupported_command: "Unsupported Command Centre command.",
  invalid_target: "Invalid target device identifier.",
}

/**
 * Owner-only view of the proposed SHADOWCORE Command Centre adapter. The
 * integration is disabled by default and the response always states that the
 * SHADOWCORE contract is unverified. No secret values are ever returned.
 */
export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response

  const resolved = await resolveCommandCentre()
  let state: CommandCentreStatusResult["state"] =
    resolved.readiness.state === "ready" ? "configuration_error" : resolved.readiness.state
  let status: CommandCentreStatusResult | null = null

  if (resolved.readiness.state === "ready") {
    const deviceId = resolved.evaluation.resolved.deviceId
    let accountId: string | null = null
    try {
      accountId = getFx1AccountId()
    } catch {
      accountId = null
    }
    if (!deviceId || !accountId) {
      state = "configuration_error"
    } else {
      status = await fetchCommandCentreStatus({
        ownerSession: { sessionReference: auth.owner.reference, accountId, deviceId },
      })
      state = status.state
    }
  }

  return json({
    enabled: resolved.readiness.enabled,
    state,
    readiness: resolved.readiness,
    contract: COMMAND_CENTRE_CONTRACT,
    permittedCommands: [...COMMAND_CENTRE_COMMANDS],
    ownerScope: COMMAND_CENTRE_SCOPE,
    status,
  })
}

/**
 * Sends one allowlisted Command Centre command (`verify-device`) for an
 * owner-authorized device.
 *
 * Chain: same-origin + owner session -> input validation -> integration
 * readiness (disabled by default) -> fresh owner authorization -> owner
 * recognition -> account-scoped device lookup -> HEART verification with a
 * signed owner assertion -> signed Command Centre command -> authorization
 * recheck -> audit. The owner identity is always derived server-side; browser
 * supplied account or owner fields are ignored.
 */
export async function POST(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response

  const body = await readJsonObject(request, 4_096)
  if (!body.ok) return body.response
  const commandRaw = body.value.command
  if (!isCommandCentreCommand(commandRaw)) {
    return json({ error: "Unsupported Command Centre command.", permittedCommands: [...COMMAND_CENTRE_COMMANDS] }, 400)
  }
  const command = commandRaw
  const targetDeviceIdRaw = body.value.deviceId
  if (typeof targetDeviceIdRaw !== "string" || !UUID_PATTERN.test(targetDeviceIdRaw)) {
    return json({ error: "A valid deviceId is required." }, 400)
  }
  const targetDeviceId = targetDeviceIdRaw

  async function audit(event: { actor: string; outcome: string; detail: Record<string, unknown> }): Promise<void> {
    try {
      await recordAuditEvent({
        actor: event.actor,
        category: "shadowcore",
        action: "command_centre_command",
        target: targetDeviceId,
        outcome: event.outcome,
        detail: event.detail,
      })
    } catch {
      // Audit persistence is best-effort and never changes the authorization decision.
    }
  }

  const resolved = await resolveCommandCentre()
  if (resolved.readiness.state !== "ready") {
    return json(
      {
        ok: false,
        state: resolved.readiness.state,
        error: FAILURE_MESSAGE[resolved.readiness.state],
        readiness: resolved.readiness,
      },
      FAILURE_STATUS[resolved.readiness.state],
    )
  }

  const fresh = requireFreshOwnerAuthorization(request, auth.owner, FRESH_AUTH_PURPOSE)
  if (!fresh.ok) {
    await audit({ actor: auth.owner.email, outcome: "fresh_auth_required", detail: { command, operation: FRESH_AUTH_PURPOSE } })
    return fresh.response
  }

  const session = await getAdminSessionDetails(getAdminSessionToken(request))
  if (!session) return json({ error: "Administrator authentication required." }, 401)
  const recognition = recognizeOwner({
    session: { email: session.email, reference: session.reference, expiresAt: session.expiresAt, deviceId: session.deviceId },
  })
  if (!recognition.recognized) {
    await audit({ actor: session.email, outcome: "owner_not_recognized", detail: { command } })
    return json({ ok: false, error: "Owner recognition failed." }, 403)
  }

  let device: DeviceRecord | null
  try {
    device = await getDeviceForOwner(auth.owner.email, targetDeviceId)
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
  if (!device) return json({ error: "Device not found." }, 404)

  const target = evaluateCommandCentreTarget({ ownerEmail: auth.owner.email, device })
  if (!target.allowed) {
    await audit({ actor: auth.owner.email, outcome: `denied:${target.code}`, detail: { command, code: target.code } })
    return json({ ok: false, error: target.reason, code: target.code }, 403)
  }

  const fx1DeviceId = resolved.evaluation.resolved.deviceId
  if (!fx1DeviceId) {
    return json({ ok: false, state: "configuration_error", error: FAILURE_MESSAGE.configuration_error }, 503)
  }

  const gate = await authorizeOwnerHeartAccess(request, COMMAND_CENTRE_SCOPE, { deviceId: fx1DeviceId })
  if (!gate.ok) {
    await audit({
      actor: auth.owner.email,
      outcome: `heart_failed:${gate.state}`,
      detail: { command, scope: COMMAND_CENTRE_SCOPE, heart: gate.state },
    })
    return json({ ok: false, error: gate.error, heart: gate.state }, gate.status)
  }

  const result = await sendCommandCentreCommand({
    command,
    targetDeviceId: target.deviceId,
    ownerSession: gate.ownerSession,
  })

  if (result.state !== "accepted") {
    await audit({
      actor: auth.owner.email,
      outcome: `command_failed:${result.state}`,
      detail: { command, state: result.state, scope: COMMAND_CENTRE_SCOPE },
    })
    return json(
      {
        ok: false,
        state: result.state,
        error: FAILURE_MESSAGE[result.state] ?? "SHADOWCORE Command Centre rejected the command.",
      },
      FAILURE_STATUS[result.state] ?? 502,
    )
  }

  const currentSession = await getAdminSessionDetails(getAdminSessionToken(request)).catch(() => null)
  const sessionOk = sessionStillAuthorized(currentSession, {
    ownerEmail: auth.owner.email,
    sessionReference: session.reference,
  })
  let deviceAfterCommand: DeviceRecord | null
  try {
    deviceAfterCommand = await getDeviceForOwner(auth.owner.email, targetDeviceId)
  } catch {
    deviceAfterCommand = null
  }
  const recheck = evaluateCommandCentreTarget({ ownerEmail: auth.owner.email, device: deviceAfterCommand })
  const recheckCode = recheck.allowed ? null : recheck.code
  if (!sessionOk || recheckCode !== null) {
    const reason = !sessionOk ? "session_changed" : (recheckCode ?? "recheck_failed")
    await audit({
      actor: auth.owner.email,
      outcome: "recheck_failed",
      detail: { command, commandId: result.commandId, reason },
    })
    return json(
      { ok: false, error: "Authorization changed during the command; the result was discarded.", reason },
      409,
    )
  }

  await audit({
    actor: auth.owner.email,
    outcome: `accepted:${result.outcome}`,
    detail: {
      command: result.command,
      commandId: result.commandId,
      scope: COMMAND_CENTRE_SCOPE,
      outcome: result.outcome,
      verified: result.verified,
    },
  })

  return json({
    ok: true,
    state: "accepted",
    command: result.command,
    commandId: result.commandId,
    deviceId: targetDeviceId,
    scope: COMMAND_CENTRE_SCOPE,
    contractVersion: SHADOWCORE_COMMAND_CENTRE_VERSION,
    outcome: result.outcome,
    verified: result.verified,
    reason: result.reason,
    checkedAt: result.checkedAt,
  })
}
