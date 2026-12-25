import { NextRequest } from "next/server.js"
import { getAdminSessionDetails, getAdminSessionToken } from "./admin-session.ts"
import { getFx1AccountId } from "./fx1-account.ts"
import type { OwnerSessionContext, OwnerSessionScope } from "./owner-session-assertion.ts"
import {
  verifyShadowcoreHeartAuthorization,
  type ClientOptions,
  type ShadowcoreHeartAuthorizationResult,
} from "./shadowcore-client.ts"

export type OwnerHeartGateSuccess = {
  ok: true
  ownerSession: OwnerSessionContext
  permissions: string[]
}

export type OwnerHeartGateFailure = {
  ok: false
  state: "authentication_required" | Exclude<ShadowcoreHeartAuthorizationResult["state"], "verified">
  status: number
  error: string
}

export type OwnerHeartGateResult = OwnerHeartGateSuccess | OwnerHeartGateFailure

const FAILURE_STATUS: Record<Exclude<ShadowcoreHeartAuthorizationResult["state"], "verified"> | "authentication_required", number> = {
  authentication_required: 401,
  not_configured: 503,
  configuration_error: 502,
  authentication_failed: 502,
  permission_denied: 403,
  invalid_request: 400,
  endpoint_not_found: 502,
  rate_limited: 429,
  service_unavailable: 503,
  request_rejected: 502,
  upstream_error: 502,
  protocol_error: 502,
}

const FAILURE_MESSAGE: Record<Exclude<ShadowcoreHeartAuthorizationResult["state"], "verified"> | "authentication_required", string> = {
  authentication_required: "Administrator authentication required.",
  not_configured: "SHADOWCORE integration is not configured.",
  configuration_error: "SHADOWCORE service configuration is invalid.",
  authentication_failed: "SHADOWCORE service authorization failed.",
  permission_denied: "SHADOWCORE HEART denied the required owner permission.",
  invalid_request: "SHADOWCORE rejected the authorization request.",
  endpoint_not_found: "SHADOWCORE HEART verification endpoint is unavailable.",
  rate_limited: "SHADOWCORE HEART is rate limited.",
  service_unavailable: "SHADOWCORE HEART is unavailable.",
  request_rejected: "SHADOWCORE HEART rejected the authorization request.",
  upstream_error: "SHADOWCORE HEART returned a server error.",
  protocol_error: "SHADOWCORE HEART returned an invalid verification response.",
}

export function mapOwnerHeartFailure(
  state: OwnerHeartGateFailure["state"],
): OwnerHeartGateFailure {
  return { ok: false, state, status: FAILURE_STATUS[state], error: FAILURE_MESSAGE[state] }
}

/**
 * Builds the verified owner-session context and requires SHADOWCORE HEART to
 * confirm the service identity, the mapped owner identity and the required
 * scope before a privileged SHADOWCORE call is issued.
 */
export async function authorizeOwnerHeartAccess(
  request: NextRequest,
  permission: OwnerSessionScope,
  options: { accountId?: string; deviceId?: string; clientOptions?: ClientOptions } = {},
): Promise<OwnerHeartGateResult> {
  const details = await getAdminSessionDetails(getAdminSessionToken(request))
  if (!details) return mapOwnerHeartFailure("authentication_required")
  const deviceId = options.deviceId ?? process.env.FX1_DEVICE_ID?.trim() ?? ""
  let accountId: string
  try {
    accountId = options.accountId ?? getFx1AccountId()
  } catch {
    return mapOwnerHeartFailure("configuration_error")
  }
  if (!deviceId) return mapOwnerHeartFailure("not_configured")
  const ownerSession: OwnerSessionContext = {
    sessionReference: details.reference,
    accountId,
    deviceId,
  }
  const heart = await verifyShadowcoreHeartAuthorization(permission, {
    ...options.clientOptions,
    ownerSession,
  })
  if (heart.state !== "verified") return mapOwnerHeartFailure(heart.state)
  return { ok: true, ownerSession, permissions: heart.permissions }
}
