import { NextRequest, NextResponse } from "next/server.js"
import { isAdminRequestAuthenticated } from "../../../../lib/admin-session.ts"
import { getFx1AccountId } from "../../../../lib/fx1-account.ts"
import { callShadowcoreLearning } from "../../../../lib/shadowcore-client.ts"

const noStore = { "Cache-Control": "no-store" }

export async function POST(
  request: NextRequest,
  context: RouteContext<"/api/learning/[recordId]">,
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
  const { recordId } = await context.params
  const result = await callShadowcoreLearning("learning/records/review", {
    accountId: getFx1AccountId(),
    deviceId,
    deviceToken,
    decision,
    recordId,
  })
  if (result.state === "not_configured") {
    return NextResponse.json({ error: "SHADOWCORE integration is not configured." }, { status: 503, headers: noStore })
  }
  if (result.state !== "response") {
    const status = result.state === "permission_denied" ? 403 : result.state === "authentication_failed" ? 502 : 503
    return NextResponse.json({ error: result.state }, { status, headers: noStore })
  }
  return NextResponse.json(result.payload, { status: result.status, headers: noStore })
}

export async function DELETE(
  request: NextRequest,
  context: RouteContext<"/api/learning/[recordId]">,
) {
  const origin = request.headers.get("origin")
  let sameOrigin = false
  try { sameOrigin = Boolean(origin && new URL(origin).origin === request.nextUrl.origin) } catch { sameOrigin = false }
  if (!sameOrigin) return NextResponse.json({ error: "Request origin rejected." }, { status: 403, headers: noStore })
  if (!isAdminRequestAuthenticated(request)) return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  const deviceId = process.env.FX1_DEVICE_ID?.trim()
  const deviceToken = process.env.FX1_DEVICE_TOKEN?.trim()
  if (!deviceId || !deviceToken) return NextResponse.json({ error: "This deployment is not registered as an FX1 device." }, { status: 503, headers: noStore })
  const { recordId } = await context.params
  const result = await callShadowcoreLearning("learning/records/delete", {
    accountId: getFx1AccountId(), deviceId, deviceToken, recordId,
  })
  if (result.state === "not_configured") return NextResponse.json({ error: "SHADOWCORE integration is not configured." }, { status: 503, headers: noStore })
  if (result.state !== "response") {
    const status = result.state === "permission_denied" ? 403 : result.state === "authentication_failed" ? 502 : 503
    return NextResponse.json({ error: result.state }, { status, headers: noStore })
  }
  return NextResponse.json(result.payload, { status: result.status, headers: noStore })
}
