import { NextRequest, NextResponse } from "next/server.js"
import { randomBytes, randomUUID } from "node:crypto"
import { isAdminRequestAuthenticated } from "../../../lib/admin-session.ts"
import { getFx1AccountId } from "../../../lib/fx1-account.ts"
import { authorizeOwnerHeartAccess } from "../../../lib/owner-heart-gate.ts"
import { callShadowcoreLearning, ownerScopeForEndpoint } from "../../../lib/shadowcore-client.ts"
import { isTrustedRequestOrigin } from "../../../lib/request-origin.ts"

const noStore = { "Cache-Control": "no-store" }

function deviceCredential() {
  const deviceId = process.env.FX1_DEVICE_ID?.trim()
  const deviceToken = process.env.FX1_DEVICE_TOKEN?.trim()
  return {
    accountId: getFx1AccountId(),
    deviceId: deviceId || "",
    deviceToken: deviceToken || "",
  }
}

async function parseBody(request: NextRequest): Promise<Record<string, unknown>> {
  const raw = await request.text()
  if (raw.length > 40_000) throw new Error("Learning request is too large.")
  try {
    const body = JSON.parse(raw) as unknown
    if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Error()
    return body as Record<string, unknown>
  } catch {
    throw new Error("Invalid learning request.")
  }
}

function learningPayload(body: Record<string, unknown>) {
  return { ...deviceCredential(), ...body }
}

export async function GET(request: NextRequest) {
  if (!isTrustedRequestOrigin(request) || !(await isAdminRequestAuthenticated(request))) {
    return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  }
  if (!process.env.FX1_DEVICE_ID?.trim() || !process.env.FX1_DEVICE_TOKEN?.trim()) {
    return NextResponse.json({ error: "This WHITE HACKER deployment is not registered as an FX1 device." }, { status: 503, headers: noStore })
  }
  const gate = await authorizeOwnerHeartAccess(request, "learning:read")
  if (!gate.ok) {
    return NextResponse.json({ error: gate.error }, { status: gate.status, headers: noStore })
  }
  const result = await callShadowcoreLearning("learning/read", learningPayload({}), { ownerSession: gate.ownerSession })
  if (result.state === "not_configured") {
    return NextResponse.json({ error: "SHADOWCORE integration is not configured." }, { status: 503, headers: noStore })
  }
  if (result.state !== "response") {
    return NextResponse.json({ error: result.state }, { status: result.state === "authentication_failed" ? 502 : 503, headers: noStore })
  }
  const payload = result.payload
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return NextResponse.json(payload, { status: result.status, headers: noStore })
  }
  // Permission status for the owner UI. HEART returns the service key's
  // effective permissions; learning:delete is reported separately because it is
  // never granted by default and is never inferred from learning:review.
  return NextResponse.json({
    ...(payload as Record<string, unknown>),
    authorization: {
      readScope: "learning:read",
      servicePermissions: gate.permissions,
      learningDelete: {
        scope: "learning:delete",
        servicePermissionGranted: gate.permissions.includes("learning:delete"),
        note: "Deleting a record also requires fresh owner authorization and SHADOWCORE HEART approval of the learning:delete scope for this owner session.",
      },
    },
  }, { status: result.status, headers: noStore })
}

export async function POST(request: NextRequest) {
  if (!isTrustedRequestOrigin(request) || !(await isAdminRequestAuthenticated(request))) {
    return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  }
  let body: Record<string, unknown>
  try {
    body = await parseBody(request)
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Invalid request." }, { status: 400, headers: noStore })
  }

  const action = typeof body.action === "string" ? body.action : ""
  let endpoint: Parameters<typeof callShadowcoreLearning>[0] | null = null
  let payload: Record<string, unknown>

  if (action === "register-device") {
    endpoint = "learning/devices/register"
  } else if (action === "revoke-device") {
    endpoint = "learning/devices/revoke"
  } else if (action === "lesson") {
    endpoint = "learning/records/lesson"
  } else if (action === "observation") {
    endpoint = "learning/observations"
  } else if (action === "feedback") {
    endpoint = "learning/feedback"
  } else if (action === "brain-query") {
    endpoint = "brain/query"
  } else {
    return NextResponse.json({ error: "Unsupported learning action." }, { status: 400, headers: noStore })
  }

  const requiredScope = ownerScopeForEndpoint(endpoint)
  if (!requiredScope) {
    return NextResponse.json({ error: "This learning action has no owner authorization scope." }, { status: 400, headers: noStore })
  }
  const gate = await authorizeOwnerHeartAccess(request, requiredScope)
  if (!gate.ok) {
    return NextResponse.json({ error: gate.error }, { status: gate.status, headers: noStore })
  }

  if (action === "register-device") {
    const deviceId = randomUUID()
    const deviceToken = randomBytes(48).toString("base64url")
    payload = {
      ...deviceCredential(),
      accountId: getFx1AccountId(),
      deviceId,
      deviceToken,
      label: typeof body.label === "string" ? body.label : "",
    }
    const result = await callShadowcoreLearning(endpoint, payload, { ownerSession: gate.ownerSession })
    if (result.state === "not_configured") {
      return NextResponse.json({ error: "SHADOWCORE integration is not configured." }, { status: 503, headers: noStore })
    }
    if (result.state !== "response") {
      const status = result.state === "authentication_failed" ? 502
        : result.state === "permission_denied" ? 403 : 503
      return NextResponse.json({ error: result.state }, { status, headers: noStore })
    }
    return NextResponse.json({
      ...(typeof result.payload === "object" && result.payload !== null ? result.payload : {}),
      deviceToken,
    }, { status: result.status, headers: noStore })
  }

  payload = learningPayload(body)
  const result = await callShadowcoreLearning(endpoint, payload, { ownerSession: gate.ownerSession })
  if (result.state === "not_configured") {
    return NextResponse.json({ error: "SHADOWCORE integration is not configured." }, { status: 503, headers: noStore })
  }
  if (result.state !== "response") {
    const status = result.state === "authentication_failed" ? 502
      : result.state === "permission_denied" ? 403 : 503
    return NextResponse.json({ error: result.state }, { status, headers: noStore })
  }
  return NextResponse.json(result.payload, { status: result.status, headers: noStore })
}
