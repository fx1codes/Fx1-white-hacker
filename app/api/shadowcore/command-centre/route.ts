import { randomUUID } from "node:crypto"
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
  COMMAND_CENTRE_FAILURE_MESSAGE,
  COMMAND_CENTRE_FAILURE_STATUS,
  COMMAND_CENTRE_SCOPE,
  fetchCommandCentreStatus,
  isCommandCentreCommand,
  resolveCommandCentre,
  sendCommandCentreCommand,
  type CommandCentreEndpointFailure,
  type CommandCentreStatusResult,
} from "../../../../lib/shadowcore-command-centre.ts"
import { executeCommandCentreCommand } from "../../../../lib/shadowcore-command-centre-executor.ts"
import { getDeviceForOwner, recordAuditEvent } from "../../../../lib/workstation-store.ts"

const FRESH_AUTH_PURPOSE = "command_centre:verify_device" as const

function readinessFailure(state: CommandCentreEndpointFailure["state"] | "disabled") {
  return {
    status: COMMAND_CENTRE_FAILURE_STATUS[state],
    body: {
      ok: false,
      state,
      error: COMMAND_CENTRE_FAILURE_MESSAGE[state],
    },
  }
}

/**
 * Owner-only view of the SHADOWCORE Command Centre adapter. The integration is
 * disabled by default; when disabled no SHADOWCORE request is made. The
 * response states the contract descriptor and never includes secret values.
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
 * Sends the single allowlisted Command Centre command (`verify-device`) for an
 * owner-authorized device.
 *
 * Chain: same-origin + verified owner session -> input validation -> readiness
 * (disabled by default) -> fresh owner authorization -> owner recognition ->
 * server-derived account/device identity -> account-scoped target lookup ->
 * HEART verification with a signed owner assertion -> required intent audit ->
 * signed Command Centre command -> post-command session/device recheck ->
 * required result audit. Browser supplied account, owner, token or permission
 * fields are ignored.
 */
export async function POST(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const owner = auth.owner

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

  async function refusalAudit(outcome: string, detail: Record<string, unknown>): Promise<void> {
    try {
      await recordAuditEvent({
        actor: owner.email,
        category: "shadowcore",
        action: "command_centre_command",
        target: targetDeviceId,
        outcome,
        detail,
      })
    } catch {
      // Refusal audits are best-effort; this path never returns an accepted result.
    }
  }

  const resolved = await resolveCommandCentre()
  if (resolved.readiness.state !== "ready") {
    const failure = readinessFailure(resolved.readiness.state)
    return json({ ...failure.body, readiness: resolved.readiness }, failure.status)
  }

  const fresh = requireFreshOwnerAuthorization(request, owner, FRESH_AUTH_PURPOSE)
  if (!fresh.ok) {
    await refusalAudit("fresh_auth_required", { command, operation: FRESH_AUTH_PURPOSE })
    return fresh.response
  }

  const session = await getAdminSessionDetails(getAdminSessionToken(request))
  if (!session) return json({ error: "Administrator authentication required." }, 401)
  const recognition = recognizeOwner({
    session: { email: session.email, reference: session.reference, expiresAt: session.expiresAt, deviceId: session.deviceId },
  })
  if (!recognition.recognized) {
    await refusalAudit("owner_not_recognized", { command })
    return json({ ok: false, error: "Owner recognition failed." }, 403)
  }

  // Server-derived deployment identity (never taken from the browser).
  const fx1DeviceId = resolved.evaluation.resolved.deviceId
  if (!fx1DeviceId) {
    const failure = readinessFailure("configuration_error")
    return json(failure.body, failure.status)
  }

  const result = await executeCommandCentreCommand({
    ownerEmail: owner.email,
    command,
    commandId: randomUUID(),
    targetDeviceId,
    resolveDevice: getDeviceForOwner,
    verifyHeart: async () => {
      const gate = await authorizeOwnerHeartAccess(request, COMMAND_CENTRE_SCOPE, { deviceId: fx1DeviceId })
      return gate.ok
        ? { ok: true, ownerSession: gate.ownerSession }
        : { ok: false, status: gate.status, state: gate.state, error: gate.error }
    },
    sendCommand: (input) => sendCommandCentreCommand(input),
    isSessionStillAuthorized: async () => {
      const current = await getAdminSessionDetails(getAdminSessionToken(request)).catch(() => null)
      return sessionStillAuthorized(current, {
        ownerEmail: owner.email,
        sessionReference: session.reference,
      })
    },
    recordAudit: async (event) => {
      await recordAuditEvent({
        actor: event.actor,
        category: "shadowcore",
        action: "command_centre_command",
        target: targetDeviceId,
        outcome: event.outcome,
        detail: event.detail,
      })
    },
  })

  return json(result.body, result.status)
}
