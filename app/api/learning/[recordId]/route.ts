import { NextRequest, NextResponse } from "next/server.js"
import { isAdminRequestAuthenticated } from "../../../../lib/admin-session.ts"
import {
  UUID_PATTERN,
  isSameOrigin,
  json,
  requireFreshOwnerAuthorization,
  requireOwner,
} from "../../../../lib/api-helpers.ts"
import { executeLearningRecordDelete, LEARNING_DELETE_SCOPE } from "../../../../lib/learning-delete.ts"
import { authorizeOwnerHeartAccess } from "../../../../lib/owner-heart-gate.ts"
import { callShadowcoreLearning } from "../../../../lib/shadowcore-client.ts"
import { isTrustedRequestOrigin } from "../../../../lib/request-origin.ts"
import { recordAuditEvent } from "../../../../lib/workstation-store.ts"

const noStore = { "Cache-Control": "no-store" }

export async function POST(
  request: NextRequest,
  context: RouteContext<"/api/learning/[recordId]">,
) {
  if (!isTrustedRequestOrigin(request)) {
    return NextResponse.json({ error: "Request origin rejected." }, { status: 403, headers: noStore })
  }
  if (!(await isAdminRequestAuthenticated(request))) {
    return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  }
  const deviceId = process.env.FX1_DEVICE_ID?.trim()
  const deviceToken = process.env.FX1_DEVICE_TOKEN?.trim()
  if (!deviceId || !deviceToken) {
    return NextResponse.json({ error: "This deployment is not registered as an FX1 device." }, { status: 503, headers: noStore })
  }
  let body: unknown
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: "Invalid review request." }, { status: 400, headers: noStore })
  }
  if (typeof body !== "object" || body === null || Array.isArray(body) || !("decision" in body)) {
    return NextResponse.json({ error: "A review decision is required." }, { status: 400, headers: noStore })
  }
  const decision = (body as { decision?: unknown }).decision
  if (decision !== "approve" && decision !== "reject") {
    return NextResponse.json({ error: "Review decision must be approve or reject." }, { status: 400, headers: noStore })
  }
  const gate = await authorizeOwnerHeartAccess(request, "learning:review", { deviceId })
  if (!gate.ok) {
    return NextResponse.json({ error: gate.error }, { status: gate.status, headers: noStore })
  }
  const { recordId } = await context.params
  const result = await callShadowcoreLearning("learning/records/review", {
    accountId: gate.ownerSession.accountId,
    deviceId: gate.ownerSession.deviceId,
    deviceToken,
    decision,
    recordId,
  }, { ownerSession: gate.ownerSession })
  if (result.state === "not_configured") {
    return NextResponse.json({ error: "SHADOWCORE integration is not configured." }, { status: 503, headers: noStore })
  }
  if (result.state !== "response") {
    const status = result.state === "permission_denied" ? 403 : result.state === "authentication_failed" ? 502 : 503
    return NextResponse.json({ error: result.state }, { status, headers: noStore })
  }
  return NextResponse.json(result.payload, { status: result.status, headers: noStore })
}

/**
 * Irreversible deletion of a MIND learning record.
 *
 * Requires, in order: trusted origin, verified owner session, a valid record ID,
 * a fresh owner authorization grant bound to this session for
 * `learning:record_delete`, an FX1 device credential, and SHADOWCORE HEART
 * verification of the explicit `learning:delete` permission (service key AND
 * owner assertion). A `learning:review` grant never authorizes this route.
 */
export async function DELETE(
  request: NextRequest,
  context: RouteContext<"/api/learning/[recordId]">,
) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response

  const { recordId } = await context.params
  // SHADOWCORE MIND record IDs are UUIDs and the delete route rejects anything else with 400.
  if (!UUID_PATTERN.test(recordId)) {
    return json({ error: "A valid learning record ID is required." }, 400)
  }

  const deviceId = process.env.FX1_DEVICE_ID?.trim()
  const deviceToken = process.env.FX1_DEVICE_TOKEN
  if (!deviceId || !deviceToken) {
    return json({ error: "This deployment is not registered as an FX1 device." }, 503)
  }

  const fresh = requireFreshOwnerAuthorization(request, auth.owner, "learning:record_delete")
  if (!fresh.ok) return fresh.response

  const result = await executeLearningRecordDelete({
    ownerEmail: auth.owner.email,
    recordId,
    verifyHeart: async () => {
      const gate = await authorizeOwnerHeartAccess(request, LEARNING_DELETE_SCOPE, { deviceId })
      return gate.ok
        ? { ok: true, ownerSession: gate.ownerSession, permissions: gate.permissions }
        : { ok: false, status: gate.status, state: gate.state, error: gate.error }
    },
    deleteRecord: (ownerSession) => callShadowcoreLearning("learning/records/delete", {
      accountId: ownerSession.accountId,
      deviceId: ownerSession.deviceId,
      deviceToken,
      recordId,
    }, { ownerSession }),
    recordAudit: (event) => recordAuditEvent({
      actor: event.actor,
      category: "learning",
      action: "learning_record_delete",
      target: recordId,
      outcome: event.outcome,
      detail: event.detail,
    }),
  })
  return json(result.body, result.status)
}
