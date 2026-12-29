import type { OwnerSessionContext, OwnerSessionScope } from "./owner-session-assertion.ts"
import type { ShadowcoreEndpointResult } from "./shadowcore-client.ts"

/**
 * Owner-mediated irreversible deletion of a MIND learning record.
 *
 * SHADOWCORE remediation PR #15 moved the delete route to a dedicated HEART
 * permission: `learning:delete`. `learning:review` (and every other scope) no
 * longer authorizes deletion, and existing grants do not satisfy it.
 *
 * Authorization chain enforced here:
 *   1. SHADOWCORE HEART verifies the service identity, the owner assertion
 *      bound to the `learning:delete` scope and the owner/device grant.
 *   2. The effective service permissions returned by HEART must literally
 *      include `learning:delete`; no other scope is accepted as a substitute.
 *   3. A durable intent audit is required BEFORE the signed request leaves
 *      WHITE HACKER. If it cannot be stored, nothing is deleted (fail closed).
 *   4. Only `{ deleted: true }` from SHADOWCORE is reported as success.
 */

export const LEARNING_DELETE_SCOPE = "learning:delete" as const satisfies OwnerSessionScope

export type LearningDeleteAuditEvent = {
  actor: string
  outcome: string
  detail: Record<string, unknown>
}

export type LearningDeleteHeartGate =
  | { ok: true; ownerSession: OwnerSessionContext; permissions: string[] }
  | { ok: false; status: number; state: string; error: string }

export type ExecuteLearningRecordDeleteDeps = {
  ownerEmail: string
  recordId: string
  verifyHeart: () => Promise<LearningDeleteHeartGate>
  deleteRecord: (ownerSession: OwnerSessionContext) => Promise<ShadowcoreEndpointResult>
  recordAudit: (event: LearningDeleteAuditEvent) => Promise<void>
}

export type LearningDeleteRouteResult = { status: number; body: Record<string, unknown> }

type DeleteFailureState = Exclude<ShadowcoreEndpointResult["state"], "response">

const DELETE_FAILURE_STATUS: Record<DeleteFailureState, number> = {
  not_configured: 503,
  configuration_error: 502,
  authentication_failed: 502,
  permission_denied: 403,
  invalid_request: 400,
  endpoint_not_found: 404,
  rate_limited: 429,
  request_rejected: 502,
  upstream_error: 502,
  service_unavailable: 503,
  protocol_error: 502,
}

const DELETE_FAILURE_MESSAGE: Record<DeleteFailureState, string> = {
  not_configured: "SHADOWCORE integration is not configured. The learning record was not deleted.",
  configuration_error: "SHADOWCORE service configuration is invalid. The learning record was not deleted.",
  authentication_failed: "SHADOWCORE service authentication failed. The learning record was not deleted.",
  permission_denied: "SHADOWCORE HEART denied the learning:delete permission. The learning record was not deleted.",
  invalid_request: "SHADOWCORE rejected the learning record identifier.",
  endpoint_not_found: "SHADOWCORE answered 404: the record was not found or is already deleted, or this SHADOWCORE deployment does not expose the learning record delete endpoint (PR #15 contract).",
  rate_limited: "SHADOWCORE rate limited the delete request.",
  request_rejected: "SHADOWCORE rejected the delete request.",
  upstream_error: "SHADOWCORE returned a server error while deleting the learning record.",
  service_unavailable: "SHADOWCORE is unavailable. The learning record was not deleted.",
  protocol_error: "SHADOWCORE returned an invalid delete response. Check the knowledge list before retrying.",
}

const DENIED_BODY = {
  ok: false,
  state: "permission_denied",
  error: "SHADOWCORE HEART did not grant the explicit learning:delete permission. The learning record was not deleted.",
  requiredScope: LEARNING_DELETE_SCOPE,
} as const

export async function executeLearningRecordDelete(
  deps: ExecuteLearningRecordDeleteDeps,
): Promise<LearningDeleteRouteResult> {
  const { ownerEmail, recordId, recordAudit } = deps

  const refusalAudit = async (outcome: string, detail: Record<string, unknown>): Promise<void> => {
    try {
      await recordAudit({ actor: ownerEmail, outcome, detail })
    } catch {
      // Denied or failed attempts never claim a deletion, so this audit is best-effort.
    }
  }

  const heart = await deps.verifyHeart()
  if (!heart.ok) {
    await refusalAudit(`heart_failed:${heart.state}`, {
      recordId,
      scope: LEARNING_DELETE_SCOPE,
      heart: heart.state,
    })
    return {
      status: heart.status,
      body: { ok: false, error: heart.error, heart: heart.state, requiredScope: LEARNING_DELETE_SCOPE },
    }
  }

  if (!heart.permissions.includes(LEARNING_DELETE_SCOPE)) {
    await refusalAudit("denied:learning_delete_not_granted", {
      recordId,
      scope: LEARNING_DELETE_SCOPE,
      grantedLearningScopes: heart.permissions.filter((permission) => permission.startsWith("learning:")),
    })
    return { status: 403, body: { ...DENIED_BODY } }
  }

  try {
    await recordAudit({
      actor: ownerEmail,
      outcome: "intent",
      detail: {
        recordId,
        scope: LEARNING_DELETE_SCOPE,
        sessionReference: heart.ownerSession.sessionReference,
        accountId: heart.ownerSession.accountId,
        deviceId: heart.ownerSession.deviceId,
        servicePermissions: heart.permissions,
      },
    })
  } catch {
    return {
      status: 503,
      body: {
        ok: false,
        state: "audit_unavailable",
        error: "The learning delete audit record could not be durably stored; the record was not deleted.",
        requiredScope: LEARNING_DELETE_SCOPE,
      },
    }
  }

  const result = await deps.deleteRecord(heart.ownerSession)

  if (result.state !== "response") {
    await refusalAudit(`delete_failed:${result.state}`, { recordId, scope: LEARNING_DELETE_SCOPE, state: result.state })
    return {
      status: DELETE_FAILURE_STATUS[result.state] ?? 502,
      body: {
        ok: false,
        state: result.state,
        error: DELETE_FAILURE_MESSAGE[result.state] ?? "SHADOWCORE rejected the learning record deletion.",
        requiredScope: LEARNING_DELETE_SCOPE,
      },
    }
  }

  const payload = result.payload
  const deleted = typeof payload === "object" && payload !== null && !Array.isArray(payload) &&
    (payload as Record<string, unknown>).deleted === true
  if (!deleted) {
    await refusalAudit("protocol_error:invalid_delete_response", {
      recordId,
      scope: LEARNING_DELETE_SCOPE,
      status: result.status,
    })
    return {
      status: 502,
      body: {
        ok: false,
        state: "protocol_error",
        error: DELETE_FAILURE_MESSAGE.protocol_error,
        requiredScope: LEARNING_DELETE_SCOPE,
      },
    }
  }

  let auditRecorded = true
  try {
    await recordAudit({
      actor: ownerEmail,
      outcome: "deleted",
      detail: {
        recordId,
        scope: LEARNING_DELETE_SCOPE,
        sessionReference: heart.ownerSession.sessionReference,
        accountId: heart.ownerSession.accountId,
        deviceId: heart.ownerSession.deviceId,
        shadowcoreDeleted: true,
      },
    })
  } catch {
    // The irreversible deletion already happened in SHADOWCORE (which keeps its
    // own HEART audit). Report it honestly and flag the missing local record.
    auditRecorded = false
  }

  return {
    status: 200,
    body: {
      ok: true,
      deleted: true,
      recordId,
      scope: LEARNING_DELETE_SCOPE,
      auditRecorded,
      ...(auditRecorded
        ? {}
        : { warning: "The record was deleted in SHADOWCORE, but the local result audit could not be persisted." }),
    },
  }
}
