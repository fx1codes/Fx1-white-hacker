import { configuredAdminEmail } from "./admin-identity.ts"
import {
  enqueueShadowcoreRevocation,
  listPendingShadowcoreRevocations,
  listShadowcoreRevocations,
  markShadowcoreRevocationAttempt,
  type ShadowcoreRevocationRecord,
} from "./admin-auth-store.ts"
import { getFx1AccountId } from "./fx1-account.ts"
import { OWNER_SESSION_ASSERTION_VERSION } from "./owner-session-assertion.ts"
import { callShadowcoreOwnerRevocation, type ClientOptions, type ShadowcoreEndpointResult } from "./shadowcore-client.ts"

const MAX_TRANSIENT_ATTEMPTS = 12

export type RevocationSummary = {
  total: number
  pending: number
  delivered: number
  failed: number
  lastError: string | null
}

export type RevocationPropagationResult = RevocationSummary & {
  state: "not_configured" | "configuration_error" | "idle" | "completed"
  attempted: number
  deliveredThisRun: number
}

function safeAccountId(): string | null {
  try {
    return getFx1AccountId()
  } catch {
    return null
  }
}

async function enqueue(input: {
  idempotencyKey: string
  subjectType: ShadowcoreRevocationRecord["subjectType"]
  sessionRef: string | null
  deviceId: string | null
  reason: string
  now?: number
}): Promise<boolean> {
  try {
    const { created } = await enqueueShadowcoreRevocation({
      idempotencyKey: input.idempotencyKey,
      subjectType: input.subjectType,
      sessionRef: input.sessionRef,
      deviceId: input.deviceId,
      accountId: safeAccountId(),
      reason: input.reason,
      revokedAt: input.now ?? Date.now(),
    })
    return created
  } catch {
    // Local revocation remains authoritative even when the propagation outbox is unavailable.
    return false
  }
}

export function recordOwnerSessionRevocation(input: {
  sessionReference: string
  reason?: string
  deviceId?: string | null
  now?: number
}): Promise<boolean> {
  return enqueue({
    idempotencyKey: `owner-session:${input.sessionReference}`,
    subjectType: "owner_session",
    sessionRef: input.sessionReference,
    deviceId: input.deviceId ?? null,
    reason: input.reason ?? "owner_session_revoked",
    now: input.now,
  })
}

export function recordRememberedDeviceRevocation(input: {
  deviceId: string
  reason?: string
  now?: number
}): Promise<boolean> {
  return enqueue({
    idempotencyKey: `remembered-device:${input.deviceId}`,
    subjectType: "remembered_device",
    sessionRef: null,
    deviceId: input.deviceId,
    reason: input.reason ?? "remembered_device_revoked",
    now: input.now,
  })
}

export function recordDeviceRevocation(input: {
  deviceId: string
  reason?: string
  now?: number
}): Promise<boolean> {
  return enqueue({
    idempotencyKey: `device:${input.deviceId}`,
    subjectType: "device",
    sessionRef: null,
    deviceId: input.deviceId,
    reason: input.reason ?? "device_revoked",
    now: input.now,
  })
}

function buildRevocationPayload(record: ShadowcoreRevocationRecord): Record<string, unknown> {
  return {
    version: OWNER_SESSION_ASSERTION_VERSION,
    idempotencyKey: record.idempotencyKey,
    subjectType: record.subjectType,
    sessionRef: record.sessionRef,
    deviceId: record.deviceId,
    accountId: record.accountId,
    reason: record.reason,
    revokedAt: record.revokedAt,
  }
}

type AttemptOutcome = { status: "pending" | "delivered" | "failed"; error: string | null }

function classifyRevocationResponse(result: ShadowcoreEndpointResult, attempts: number): AttemptOutcome | null {
  if (result.state === "not_configured" || result.state === "configuration_error") return null
  if (result.state === "response") {
    if (result.status >= 200 && result.status < 300) return { status: "delivered", error: null }
    return result.status === 429 || result.status >= 500
      ? transientOutcome(`response_${result.status}`, attempts)
      : { status: "failed", error: `response_${result.status}` }
  }
  switch (result.state) {
    case "endpoint_not_found":
      // The SHADOWCORE contract endpoint is not deployed yet; keep the revocation queued
      // so it is delivered automatically once the endpoint becomes available.
      return { status: "pending", error: "endpoint_not_found" }
    case "authentication_failed":
      // Service key rotation or a temporary credential mismatch: keep the revocation queued
      // so delivery succeeds once the signed service identity is valid again.
      return transientOutcome("authentication_failed", attempts)
    case "permission_denied":
    case "invalid_request":
    case "protocol_error":
      return { status: "failed", error: result.state }
    case "rate_limited":
    case "service_unavailable":
    case "upstream_error":
    case "request_rejected":
      return transientOutcome(result.state, attempts)
    default:
      return { status: "failed", error: "unexpected_state" }
  }
}

function transientOutcome(reason: string, attempts: number): AttemptOutcome {
  return attempts + 1 >= MAX_TRANSIENT_ATTEMPTS
    ? { status: "failed", error: `${reason}_retry_exhausted` }
    : { status: "pending", error: reason }
}

export type ShadowcoreRevocationStatus = {
  id: string
  subjectType: ShadowcoreRevocationRecord["subjectType"]
  status: ShadowcoreRevocationRecord["status"]
  attempts: number
  lastAttemptAt: string | null
  lastError: string | null
  revokedAt: string
  deliveredAt: string | null
}

/** Per-record delivery status without session references, device IDs or account IDs. */
export async function listShadowcoreRevocationStatuses(limit = 50): Promise<ShadowcoreRevocationStatus[]> {
  try {
    const records = await listShadowcoreRevocations(limit)
    return records.map((record) => ({
      id: record.id,
      subjectType: record.subjectType,
      status: record.status,
      attempts: record.attempts,
      lastAttemptAt: record.lastAttemptAt,
      lastError: record.lastError,
      revokedAt: record.revokedAt,
      deliveredAt: record.deliveredAt,
    }))
  } catch {
    return []
  }
}

export async function summarizeShadowcoreRevocations(limit = 200): Promise<RevocationSummary> {
  try {
    const records = await listShadowcoreRevocations(limit)
    return {
      total: records.length,
      pending: records.filter((record) => record.status === "pending").length,
      delivered: records.filter((record) => record.status === "delivered").length,
      failed: records.filter((record) => record.status === "failed").length,
      lastError: records.find((record) => record.lastError)?.lastError ?? null,
    }
  } catch {
    return { total: 0, pending: 0, delivered: 0, failed: 0, lastError: "revocation_store_unavailable" }
  }
}

/**
 * Delivers queued WHITE HACKER revocations to the SHADOWCORE HEART revocation
 * contract endpoint. Transient transport failures stay pending for retry;
 * missing endpoints or configuration failures surface as failed records.
 */
export async function propagateShadowcoreRevocations(options: {
  limit?: number
  now?: () => number
  clientOptions?: ClientOptions
} = {}): Promise<RevocationPropagationResult> {
  const now = options.now ?? Date.now
  let pendingRecords: ShadowcoreRevocationRecord[]
  try {
    pendingRecords = await listPendingShadowcoreRevocations(options.limit ?? 10)
  } catch {
    const summary = await summarizeShadowcoreRevocations()
    return { ...summary, state: "configuration_error", attempted: 0, deliveredThisRun: 0 }
  }
  if (pendingRecords.length === 0) {
    const summary = await summarizeShadowcoreRevocations()
    return { ...summary, state: "idle", attempted: 0, deliveredThisRun: 0 }
  }

  let attempted = 0
  let deliveredThisRun = 0
  let state: RevocationPropagationResult["state"] = "completed"
  for (const record of pendingRecords) {
    const result = await callShadowcoreOwnerRevocation(buildRevocationPayload(record), options.clientOptions)
    if (result.state === "not_configured" || result.state === "configuration_error") {
      state = result.state
      break
    }
    attempted += 1
    const outcome = classifyRevocationResponse(result, record.attempts)
    if (!outcome) break
    if (outcome.status === "delivered") deliveredThisRun += 1
    await markShadowcoreRevocationAttempt(record.id, outcome, Math.floor(now() / 1000))
  }
  const summary = await summarizeShadowcoreRevocations()
  return { ...summary, state, attempted, deliveredThisRun }
}

export function describeOwnerSessionRevocationPolicy(): string {
  return configuredAdminEmail()
    ? "Owner session and remembered-device revocations are queued durably and propagated to SHADOWCORE HEART."
    : "Owner identity is not configured; revocations cannot be propagated until FX1_ADMIN_EMAIL is set."
}
