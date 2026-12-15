import { NextRequest, NextResponse } from "next/server.js"
import { isAdminRequestAuthenticated } from "../../../../lib/admin-session.ts"
import { readFx1DeviceConfiguration } from "../../../../lib/fx1-device.ts"
import { callShadowcoreLearning } from "../../../../lib/shadowcore-client.ts"

const noStore = { "Cache-Control": "no-store" }

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ recordId: string }> },
) {
  const origin = request.headers.get("origin")
  let sameOrigin = false
  try {
    sameOrigin = Boolean(origin && new URL(origin).origin === request.nextUrl.origin)
  } catch {
    sameOrigin = false
  }
  if (!sameOrigin) {
    return NextResponse.json({ error: "Request origin rejected." }, { status: 403, headers: noStore })
  }
  if (!isAdminRequestAuthenticated(request)) {
    return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  }
  const config = readFx1DeviceConfiguration()
  if (config.state !== "configured") return NextResponse.json({ error: `WHITE HACKER device credentials are ${config.state}; ask a SHADOWCORE administrator to enroll or repair this device.` }, { status: 503, headers: noStore })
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
  const { recordId } = await context.params
  const result = await callShadowcoreLearning("learning/records/review", {
    ...config.credential,
    decision,
    recordId,
  })
  if (result.state === "not_configured") {
    return NextResponse.json({ error: "SHADOWCORE integration is not configured." }, { status: 503, headers: noStore })
  }
  if (result.state !== "response") {
    const status = result.state === "permission_denied" ? 403 : result.state === "authentication_failed" ? 502 : 503
    const error = result.state === "authentication_failed" ? "SHADOWCORE rejected the service or device credentials. Ask the SHADOWCORE administrator to verify enrollment, account binding, expiry, revocation, or key rotation." : result.state
    return NextResponse.json({ error }, { status, headers: noStore })
  }
  return NextResponse.json(result.payload, { status: result.status, headers: noStore })
}

export async function DELETE(
  request: NextRequest,
  context: { params: Promise<{ recordId: string }> },
) {
  const origin = request.headers.get("origin")
  let sameOrigin = false
  try { sameOrigin = Boolean(origin && new URL(origin).origin === request.nextUrl.origin) } catch { sameOrigin = false }
  if (!sameOrigin) return NextResponse.json({ error: "Request origin rejected." }, { status: 403, headers: noStore })
  if (!isAdminRequestAuthenticated(request)) return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  const config = readFx1DeviceConfiguration()
  if (config.state !== "configured") return NextResponse.json({ error: `WHITE HACKER device credentials are ${config.state}; ask a SHADOWCORE administrator to enroll or repair this device.` }, { status: 503, headers: noStore })
  const { recordId } = await context.params
  const result = await callShadowcoreLearning("learning/records/delete", {
    ...config.credential, recordId,
  })
  if (result.state === "not_configured") return NextResponse.json({ error: "SHADOWCORE integration is not configured." }, { status: 503, headers: noStore })
  if (result.state !== "response") {
    const status = result.state === "permission_denied" ? 403 : result.state === "authentication_failed" ? 502 : 503
    const error = result.state === "authentication_failed" ? "SHADOWCORE rejected the service or device credentials. Ask the SHADOWCORE administrator to verify enrollment, account binding, expiry, revocation, or key rotation." : result.state
    return NextResponse.json({ error }, { status, headers: noStore })
  }
  return NextResponse.json(result.payload, { status: result.status, headers: noStore })
}
