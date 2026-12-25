import { randomUUID } from "node:crypto"
import { NextRequest } from "next/server.js"
import {
  UUID_PATTERN,
  isSameOrigin,
  json,
  readJsonObject,
  requireOwner,
} from "../../../../../lib/api-helpers.ts"
import { getAdminSessionDetails, getAdminSessionToken } from "../../../../../lib/admin-session.ts"
import { authorizeOwnerHeartAccess } from "../../../../../lib/owner-heart-gate.ts"
import { readOwnerFreshAuthToken, verifyOwnerFreshAuthGrant } from "../../../../../lib/owner-fresh-auth.ts"
import { recognizeOwner } from "../../../../../lib/owner-identity.ts"
import { callShadowcoreLearning } from "../../../../../lib/shadowcore-client.ts"
import {
  DEVICE_SHADOWCORE_CAPABILITIES,
  createChainSteps,
  evaluateDeviceCapabilityAuthorization,
  isDeviceShadowcoreCapability,
  sessionStillAuthorized,
  shadowcoreScopeForDeviceCapability,
  updateChainStep,
  type DeviceCapabilityAuthorization,
  type DeviceChainDevice,
  type DeviceChainStep,
} from "../../../../../lib/shadowcore-device-chain.ts"
import { getDeviceForOwner, recordAuditEvent, type DeviceRecord } from "../../../../../lib/workstation-store.ts"

type RouteContext = { params: Promise<{ id: string }> }

function chainDevice(device: DeviceRecord): DeviceChainDevice {
  return {
    id: device.id,
    ownerEmail: device.ownerEmail,
    name: device.name,
    platform: device.platform,
    platformDetail: device.platformDetail,
    status: device.status,
    permissionProfile: device.permissionProfile,
    revokedAt: device.revokedAt,
  }
}

async function audit(event: {
  actor: string
  action: string
  target: string
  outcome: string
  detail: Record<string, unknown>
}): Promise<boolean> {
  try {
    await recordAuditEvent({
      actor: event.actor,
      category: "device",
      action: event.action,
      target: event.target,
      outcome: event.outcome,
      detail: event.detail,
    })
    return true
  } catch {
    return false
  }
}

function finishAuditStep(steps: DeviceChainStep[], ok: boolean): DeviceChainStep[] {
  return updateChainStep(
    steps,
    "audit",
    ok ? "passed" : "pending",
    ok ? "Decision recorded in the WHITE HACKER audit log." : "Audit store unavailable; the decision was returned without persistence.",
  )
}

function parseBrainResponse(payload: unknown, requestId: string): {
  content: string
  interactionId: string
  provider: string
  model: string
} | null {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null
  const record = payload as {
    requestId?: unknown
    interactionId?: unknown
    message?: { content?: unknown; providerUsed?: unknown; modelUsed?: unknown }
  }
  const content = record.message?.content
  if (record.requestId !== requestId) return null
  if (typeof record.interactionId !== "string" || record.interactionId.length === 0) return null
  if (typeof content !== "string" || content.trim().length === 0) return null
  return {
    content,
    interactionId: record.interactionId,
    provider: typeof record.message?.providerUsed === "string" ? record.message.providerUsed : "shadowcore-brain",
    model: typeof record.message?.modelUsed === "string" ? record.message.modelUsed : "selected-by-shadowcore",
  }
}

function operationFailureStatus(state: string): number {
  if (state === "rate_limited") return 429
  if (state === "permission_denied") return 403
  if (state === "invalid_request") return 400
  if (state === "not_configured" || state === "service_unavailable") return 503
  return 502
}

/**
 * Owner-mediated SHADOWCORE capability request for an authorized device.
 *
 * Chain: WHITE HACKER owner authentication → pre-flight device permission →
 * fresh owner authorization → signed service request with owner assertion →
 * SHADOWCORE HEART verification → device/account permission verification →
 * BRAIN / MIND operation → authorization recheck → audit. If the session or the
 * device authorization changes during the operation, the result is discarded.
 */
export async function POST(request: NextRequest, context: RouteContext) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const { id } = await context.params
  if (!UUID_PATTERN.test(id)) return json({ error: "Device not found." }, 404)

  const body = await readJsonObject(request, 8_192)
  if (!body.ok) return body.response
  const capabilityRaw = body.value.capability
  if (!isDeviceShadowcoreCapability(capabilityRaw)) {
    return json({ error: "Unsupported SHADOWCORE capability." }, 400)
  }
  const capability = capabilityRaw
  const definition = DEVICE_SHADOWCORE_CAPABILITIES[capability]
  let query = ""
  if (definition.requiresQuery) {
    const candidate = typeof body.value.query === "string" ? body.value.query.trim() : ""
    if (candidate.length < 1 || candidate.length > 2_000) {
      return json({ error: "A query of 1–2000 characters is required for a BRAIN request." }, 400)
    }
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(candidate)) {
      return json({ error: "Query contains unsupported control characters." }, 400)
    }
    query = candidate
  }

  let steps = createChainSteps()

  const session = await getAdminSessionDetails(getAdminSessionToken(request))
  if (!session) return json({ error: "Administrator authentication required." }, 401)
  const recognition = recognizeOwner({
    session: { email: session.email, reference: session.reference, expiresAt: session.expiresAt, deviceId: session.deviceId },
  })
  if (!recognition.recognized) {
    steps = updateChainStep(steps, "owner_authentication", "failed", recognition.detail)
    const audited = await audit({
      actor: session.email,
      action: "device_capability_requested",
      target: id,
      outcome: "owner_not_recognized",
      detail: { capability, recognition: recognition.state },
    })
    steps = finishAuditStep(steps, audited)
    return json({ ok: false, error: "Owner recognition failed.", chain: steps }, 403)
  }
  steps = updateChainStep(
    steps,
    "owner_authentication",
    "passed",
    `Owner session ${session.reference} recognised as primary administrator for ${session.email}.`,
  )

  let device: DeviceRecord | null
  try {
    device = await getDeviceForOwner(auth.owner.email, id)
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
  if (!device) return json({ error: "Device not found." }, 404)

  const preflight = evaluateDeviceCapabilityAuthorization({
    ownerEmail: auth.owner.email,
    device: chainDevice(device),
    capability,
  })
  if (!preflight.allowed) {
    steps = updateChainStep(steps, "device_permission", "failed", preflight.reason)
    steps = updateChainStep(steps, "heart_verification", "skipped", "Pre-flight device permission failed before any SHADOWCORE request was signed.")
    steps = updateChainStep(steps, "operation", "skipped", "No SHADOWCORE operation was attempted.")
    steps = updateChainStep(steps, "authorization_recheck", "skipped", "Nothing to recheck.")
    const audited = await audit({
      actor: auth.owner.email,
      action: "device_capability_requested",
      target: id,
      outcome: `denied:${preflight.code}`,
      detail: { capability, code: preflight.code },
    })
    steps = finishAuditStep(steps, audited)
    return json({ ok: false, error: preflight.reason, code: preflight.code, chain: steps }, 403)
  }

  const grant = verifyOwnerFreshAuthGrant(readOwnerFreshAuthToken(request) ?? undefined, {
    sessionReference: auth.owner.reference,
    purpose: "device:capability_request",
  })
  if (!grant) {
    steps = updateChainStep(steps, "owner_authentication", "failed", "Fresh owner authorization (device:capability_request) is required before a SHADOWCORE request can be issued.")
    steps = updateChainStep(steps, "heart_verification", "skipped", "No SHADOWCORE request was sent.")
    steps = updateChainStep(steps, "operation", "skipped", "No SHADOWCORE operation was attempted.")
    steps = updateChainStep(steps, "authorization_recheck", "skipped", "Nothing to recheck.")
    const audited = await audit({
      actor: auth.owner.email,
      action: "owner_authorization_denied",
      target: id,
      outcome: "fresh_auth_required",
      detail: { operation: "device:capability_request", capability },
    })
    steps = finishAuditStep(steps, audited)
    return json({
      ok: false,
      error: "Fresh owner authorization required for this operation.",
      reauthRequired: true,
      purpose: "device:capability_request",
      chain: steps,
    }, 403)
  }

  const fx1DeviceId = process.env.FX1_DEVICE_ID?.trim()
  const fx1DeviceToken = process.env.FX1_DEVICE_TOKEN
  if (!fx1DeviceId || !fx1DeviceToken) {
    steps = updateChainStep(steps, "signed_service_request", "failed", "FX1_DEVICE_ID and FX1_DEVICE_TOKEN must be configured for device-authorized SHADOWCORE calls.")
    steps = updateChainStep(steps, "heart_verification", "skipped", "No SHADOWCORE request was sent.")
    steps = updateChainStep(steps, "operation", "skipped", "No SHADOWCORE operation was attempted.")
    steps = updateChainStep(steps, "authorization_recheck", "skipped", "Nothing to recheck.")
    const audited = await audit({
      actor: auth.owner.email,
      action: "device_capability_requested",
      target: id,
      outcome: "device_credential_missing",
      detail: { capability, scope: definition.scope },
    })
    steps = finishAuditStep(steps, audited)
    return json({ ok: false, error: "This WHITE HACKER deployment is not registered as an FX1 device for SHADOWCORE.", chain: steps }, 503)
  }

  const scope = shadowcoreScopeForDeviceCapability(capability)
  const gate = await authorizeOwnerHeartAccess(request, scope, { deviceId: fx1DeviceId })
  if (!gate.ok) {
    const configurationFailure = gate.state === "not_configured" || gate.state === "configuration_error" || gate.state === "authentication_required"
    steps = updateChainStep(
      steps,
      "signed_service_request",
      configurationFailure ? "failed" : "passed",
      configurationFailure
        ? "A signed service request could not be created because the service channel is not configured."
        : `Signed FX1-SERVICE-REQUEST-V1 request with a fresh nonce-bound owner assertion (${scope}) was sent to SHADOWCORE HEART.`,
    )
    steps = updateChainStep(steps, "heart_verification", configurationFailure ? "skipped" : "failed", gate.error)
    steps = updateChainStep(steps, "device_permission", "skipped", "HEART did not verify the service identity.")
    steps = updateChainStep(steps, "operation", "skipped", "No SHADOWCORE operation was attempted.")
    steps = updateChainStep(steps, "authorization_recheck", "skipped", "Nothing to recheck.")
    const audited = await audit({
      actor: auth.owner.email,
      action: "device_capability_requested",
      target: id,
      outcome: `heart_failed:${gate.state}`,
      detail: { capability, scope, heart: gate.state },
    })
    steps = finishAuditStep(steps, audited)
    return json({ ok: false, error: gate.error, heart: gate.state, chain: steps }, gate.status)
  }
  steps = updateChainStep(
    steps,
    "signed_service_request",
    "passed",
    `Signed FX1-SERVICE-REQUEST-V1 request with a fresh nonce-bound FX1-OWNER-SESSION-V1 assertion (${scope}).`,
  )
  steps = updateChainStep(
    steps,
    "heart_verification",
    "passed",
    `HEART verified the white-hacker service identity. Granted permissions: ${gate.permissions.join(", ") || "none"}.`,
  )

  // Device/account permission verification is repeated after HEART confirmation
  // so a revocation that landed while HEART was answering is still honoured.
  let deviceBeforeOperation: DeviceRecord | null
  try {
    deviceBeforeOperation = await getDeviceForOwner(auth.owner.email, id)
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
  const verifiedDevice = evaluateDeviceCapabilityAuthorization({
    ownerEmail: auth.owner.email,
    device: deviceBeforeOperation ? chainDevice(deviceBeforeOperation) : null,
    capability,
  })
  if (!verifiedDevice.allowed) {
    steps = updateChainStep(steps, "device_permission", "failed", verifiedDevice.reason)
    steps = updateChainStep(steps, "operation", "skipped", "Device permission changed before the operation started.")
    steps = updateChainStep(steps, "authorization_recheck", "skipped", "Nothing to recheck.")
    const audited = await audit({
      actor: auth.owner.email,
      action: "device_capability_requested",
      target: id,
      outcome: `denied:${verifiedDevice.code}`,
      detail: { capability, scope, code: verifiedDevice.code },
    })
    steps = finishAuditStep(steps, audited)
    return json({ ok: false, error: verifiedDevice.reason, code: verifiedDevice.code, chain: steps }, 403)
  }
  steps = updateChainStep(
    steps,
    "device_permission",
    "passed",
    `Device ${verifiedDevice.deviceId} belongs to the owner account, is authorized with the ${verifiedDevice.profile} profile, and its capability ${capability} is permitted for scope ${scope}.`,
  )

  const requestId = randomUUID()
  const operation = capability === "brain:query"
    ? await callShadowcoreLearning(
        "brain/query",
        {
          accountId: gate.ownerSession.accountId,
          deviceId: gate.ownerSession.deviceId,
          deviceToken: fx1DeviceToken,
          requestId,
          prompt: query,
        },
        { ownerSession: gate.ownerSession },
      )
    : await callShadowcoreLearning(
        "learning/read",
        {
          accountId: gate.ownerSession.accountId,
          deviceId: gate.ownerSession.deviceId,
          deviceToken: fx1DeviceToken,
        },
        { ownerSession: gate.ownerSession },
      )

  let operationResult: Record<string, unknown> | null = null
  let operationError: { state: string; error: string } | null = null
  if (operation.state !== "response") {
    operationError = {
      state: operation.state,
      error: operation.state === "permission_denied"
        ? "SHADOWCORE denied the requested capability scope."
        : operation.state === "not_configured"
          ? "SHADOWCORE integration is not configured."
          : operation.state === "service_unavailable"
            ? "SHADOWCORE is unavailable."
            : `SHADOWCORE rejected the operation (${operation.state}).`,
    }
    steps = updateChainStep(steps, "operation", "failed", operationError.error)
  } else if (capability === "brain:query") {
    const parsed = parseBrainResponse(operation.payload, requestId)
    if (!parsed) {
      operationError = { state: "protocol_error", error: "SHADOWCORE returned an invalid or uncorrelated BRAIN response." }
      steps = updateChainStep(steps, "operation", "failed", operationError.error)
    } else {
      operationResult = { ...parsed }
      steps = updateChainStep(steps, "operation", "passed", `BRAIN answered request ${requestId} for the authorized device.`)
    }
  } else if (operation.payload && typeof operation.payload === "object" && !Array.isArray(operation.payload)) {
    operationResult = { payload: operation.payload }
    steps = updateChainStep(steps, "operation", "passed", "MIND returned the approved knowledge snapshot for the authorized device.")
  } else {
    operationError = { state: "protocol_error", error: "SHADOWCORE returned an invalid learning snapshot." }
    steps = updateChainStep(steps, "operation", "failed", operationError.error)
  }

  // Authorization recheck: the owner session and the device record must still be
  // valid. Any change during the operation discards the result.
  const currentSession = await getAdminSessionDetails(getAdminSessionToken(request)).catch(() => null)
  const sessionOk = sessionStillAuthorized(currentSession, {
    ownerEmail: auth.owner.email,
    sessionReference: session.reference,
  })
  let deviceAfterOperation: DeviceRecord | null = null
  try {
    deviceAfterOperation = await getDeviceForOwner(auth.owner.email, id)
  } catch {
    deviceAfterOperation = null
  }
  const recheck: DeviceCapabilityAuthorization = deviceAfterOperation
    ? evaluateDeviceCapabilityAuthorization({
        ownerEmail: auth.owner.email,
        device: chainDevice(deviceAfterOperation),
        capability,
      })
    : { allowed: false, code: "device_not_found", reason: "Device record could not be re-read." }

  const recheckFailureReason = !recheck.allowed ? recheck.reason : null
  const recheckFailureCode = !recheck.allowed ? recheck.code : null
  if (!sessionOk || recheckFailureReason !== null) {
    const reason = !sessionOk
      ? "The owner session expired or was revoked during the operation."
      : (recheckFailureReason ?? "Device authorization is no longer valid.")
    steps = updateChainStep(steps, "authorization_recheck", "failed", reason)
    const audited = await audit({
      actor: auth.owner.email,
      action: "device_capability_requested",
      target: id,
      outcome: "recheck_failed",
      detail: { capability, scope, requestId, reason: !sessionOk ? "session_changed" : (recheckFailureCode ?? "recheck_failed") },
    })
    steps = finishAuditStep(steps, audited)
    return json({
      ok: false,
      error: "Authorization changed during the operation; the result was discarded.",
      reason: !sessionOk ? "session_changed" : (recheckFailureCode ?? "recheck_failed"),
      chain: steps,
    }, 409)
  }
  steps = updateChainStep(
    steps,
    "authorization_recheck",
    "passed",
    "Owner session and device authorization were rechecked after the operation; both are still valid.",
  )

  const audited = await audit({
    actor: auth.owner.email,
    action: "device_capability_requested",
    target: id,
    outcome: operationError ? `operation_failed:${operationError.state}` : "authorized",
    detail: {
      capability,
      scope,
      requestId: capability === "brain:query" ? requestId : undefined,
      queryLength: query.length,
      devicePermissionProfile: verifiedDevice.profile,
    },
  })
  steps = finishAuditStep(steps, audited)

  if (operationError) {
    return json({ ok: false, error: operationError.error, operation: operationError.state, chain: steps }, operationFailureStatus(operationError.state))
  }
  return json({
    ok: true,
    deviceId: id,
    deviceName: verifiedDevice.deviceId === id ? (deviceBeforeOperation?.name ?? device?.name ?? "") : "",
    capability: definition.label,
    scope,
    requestId: capability === "brain:query" ? requestId : null,
    result: operationResult,
    chain: steps,
  })
}
