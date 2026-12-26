import type { OwnerSessionContext } from "./owner-session-assertion.ts"
import {
  COMMAND_CENTRE_FAILURE_MESSAGE,
  COMMAND_CENTRE_FAILURE_STATUS,
  COMMAND_CENTRE_PHYSICAL_CONNECTIVITY_NOTE,
  COMMAND_CENTRE_SCOPE,
  COMMAND_CENTRE_TARGET_REJECTED_MESSAGE,
  SHADOWCORE_COMMAND_CENTRE_VERSION,
  evaluateCommandCentreTarget,
  type CommandCentreCommand,
  type CommandCentreCommandResult,
} from "./shadowcore-command-centre.ts"
import type { DeviceRecord } from "./workstation-store.ts"

/**
 * Command Centre command execution with a fail-closed audit policy.
 *
 * Audit policy for the command path:
 *  - intent audit (before the signed SHADOWCORE command) is required. If it
 *    cannot be stored, the command is not sent and the route answers 503.
 *  - result audit (after a successful SHADOWCORE verification and a passed
 *    authorization recheck) is required. If it cannot be stored, the route
 *    answers 503 and the result is never reported as accepted.
 *  - refusal and failure audits never lead to an accepted result, so they are
 *    best-effort and cannot mask the real denial.
 *
 * A failed post-command authorization recheck always returns 409 before the
 * result audit, so a revoked session or device can never be reported as
 * accepted.
 */

export type CommandCentreAuditEvent = {
  actor: string
  outcome: string
  detail: Record<string, unknown>
}

export type CommandCentreHeartGate =
  | { ok: true; ownerSession: OwnerSessionContext }
  | { ok: false; status: number; state: string; error: string }

export type ExecuteCommandCentreCommandDeps = {
  ownerEmail: string
  command: CommandCentreCommand
  commandId: string
  targetDeviceId: string
  resolveDevice: (ownerEmail: string, deviceId: string) => Promise<DeviceRecord | null>
  verifyHeart: () => Promise<CommandCentreHeartGate>
  sendCommand: (input: {
    command: CommandCentreCommand
    commandId: string
    targetDeviceId: string
    ownerSession: OwnerSessionContext
  }) => Promise<CommandCentreCommandResult>
  isSessionStillAuthorized: () => Promise<boolean>
  recordAudit: (event: CommandCentreAuditEvent) => Promise<void>
}

export type CommandCentreRouteResult = { status: number; body: Record<string, unknown> }

const AUDIT_UNAVAILABLE = {
  ok: false,
  state: "audit_unavailable",
  error: "The Command Centre audit record could not be durably stored; no command result was accepted.",
} as const

export async function executeCommandCentreCommand(
  deps: ExecuteCommandCentreCommandDeps,
): Promise<CommandCentreRouteResult> {
  const { ownerEmail, command, commandId, targetDeviceId, recordAudit } = deps

  const refusalAudit = async (outcome: string, detail: Record<string, unknown>): Promise<void> => {
    try {
      await recordAudit({ actor: ownerEmail, outcome, detail })
    } catch {
      // Refusal/failure responses never claim success, so this audit is best-effort.
    }
  }

  const requiredAudit = async (outcome: string, detail: Record<string, unknown>): Promise<boolean> => {
    try {
      await recordAudit({ actor: ownerEmail, outcome, detail })
      return true
    } catch {
      return false
    }
  }

  let device: DeviceRecord | null
  try {
    device = await deps.resolveDevice(ownerEmail, targetDeviceId)
  } catch {
    return { status: 503, body: { error: "Device registry is temporarily unavailable." } }
  }
  if (!device) return { status: 404, body: { error: "Device not found." } }

  // 1. Owner-authorized registry record (account-scoped).
  const target = evaluateCommandCentreTarget({ ownerEmail, device })
  if (!target.allowed) {
    await refusalAudit(`denied:${target.code}`, { commandId, command, code: target.code })
    return { status: 403, body: { ok: false, error: target.reason, code: target.code } }
  }

  // 2. SHADOWCORE HEART authorization of the service identity and devices:read owner scope.
  const heart = await deps.verifyHeart()
  if (!heart.ok) {
    await refusalAudit(`heart_failed:${heart.state}`, {
      commandId,
      command,
      scope: COMMAND_CENTRE_SCOPE,
      heart: heart.state,
    })
    return { status: heart.status, body: { ok: false, error: heart.error, heart: heart.state } }
  }

  // 3. Intent audit is required before the signed command leaves WHITE HACKER.
  const intentRecorded = await requiredAudit("intent", {
    commandId,
    command,
    targetDeviceId,
    scope: COMMAND_CENTRE_SCOPE,
  })
  if (!intentRecorded) {
    return { status: 503, body: { ...AUDIT_UNAVAILABLE, commandId } }
  }

  // 4. One signed SHADOWCORE Command Centre command carrying the selected target.
  const result = await deps.sendCommand({
    command,
    commandId,
    targetDeviceId: target.deviceId,
    ownerSession: heart.ownerSession,
  })
  // SHADOWCORE HEART completed the target check and rejected the binding:
  // this is a denial, never an accepted verification.
  if (result.state === "target_rejected") {
    await refusalAudit("command_failed:target_rejected", {
      commandId,
      command,
      targetDeviceId: target.deviceId,
      state: result.state,
      scope: COMMAND_CENTRE_SCOPE,
    })
    return {
      status: 403,
      body: {
        ok: false,
        state: "target_rejected",
        error: COMMAND_CENTRE_TARGET_REJECTED_MESSAGE,
        commandId,
      },
    }
  }
  if (result.state !== "accepted") {
    await refusalAudit(`command_failed:${result.state}`, {
      commandId,
      command,
      state: result.state,
      scope: COMMAND_CENTRE_SCOPE,
    })
    return {
      status: COMMAND_CENTRE_FAILURE_STATUS[result.state] ?? 502,
      body: {
        ok: false,
        state: result.state,
        error: COMMAND_CENTRE_FAILURE_MESSAGE[result.state] ?? "SHADOWCORE Command Centre rejected the command.",
        commandId,
      },
    }
  }

  // 5. Post-command recheck: session still active and device still owner-authorized.
  let sessionOk = false
  try {
    sessionOk = await deps.isSessionStillAuthorized()
  } catch {
    sessionOk = false
  }
  let deviceAfter: DeviceRecord | null = null
  try {
    deviceAfter = await deps.resolveDevice(ownerEmail, targetDeviceId)
  } catch {
    deviceAfter = null
  }
  const recheck = evaluateCommandCentreTarget({ ownerEmail, device: deviceAfter })
  const recheckCode = recheck.allowed ? null : recheck.code
  if (!sessionOk || recheckCode !== null) {
    const reason = !sessionOk ? "session_changed" : (recheckCode ?? "recheck_failed")
    await refusalAudit("recheck_failed", { commandId, command, reason })
    return {
      status: 409,
      body: {
        ok: false,
        error: "Authorization changed during the command; the result was discarded.",
        reason,
        commandId,
      },
    }
  }

  // 6. Result audit is required: an accepted result is only returned once durable.
  const resultRecorded = await requiredAudit("verified", {
    commandId,
    command,
    targetDeviceId,
    scope: COMMAND_CENTRE_SCOPE,
    verified: result.verified,
    targetDeviceVerification: result.verification.targetDeviceVerification,
  })
  if (!resultRecorded) {
    return { status: 503, body: { ...AUDIT_UNAVAILABLE, commandId } }
  }

  return {
    status: 200,
    body: {
      ok: true,
      state: "accepted",
      command: result.command,
      commandId,
      deviceId: targetDeviceId,
      scope: COMMAND_CENTRE_SCOPE,
      contractVersion: SHADOWCORE_COMMAND_CENTRE_VERSION,
      outcome: "verified",
      verified: result.verified,
      // A successful verify-device proves the registry record, HEART, the
      // calling deployment credential and SHADOWCORE's target binding for the
      // transmitted targetDeviceId; it never proves physical connectivity or
      // that the deployment credential itself authorizes the target.
      verification: {
        ownerAuthorizedRegistryRecord: true,
        shadowcoreHeartAuthorization: result.verification.shadowcoreHeartAuthorization,
        deploymentCredentialVerification: result.verification.deploymentCredentialVerification,
        targetDeviceVerification: result.verification.targetDeviceVerification,
        physicalConnectivity: result.verification.physicalConnectivity,
        physicalConnectivityNote: COMMAND_CENTRE_PHYSICAL_CONNECTIVITY_NOTE,
      },
    },
  }
}
