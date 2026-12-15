import { NextRequest, NextResponse } from "next/server.js"
import { randomUUID } from "node:crypto"
import { isAdminRequestAuthenticated } from "../../../lib/admin-session.ts"
import { readFx1DeviceConfiguration } from "../../../lib/fx1-device.ts"
import { callShadowcoreLearning } from "../../../lib/shadowcore-client.ts"

const noStore = { "Cache-Control": "no-store" }

function sameOrigin(request: NextRequest): boolean {
  const origin = request.headers.get("origin")
  if (!origin) return request.headers.get("sec-fetch-site") === "same-origin"
  try { return new URL(origin).origin === request.nextUrl.origin } catch { return false }
}

function configurationError(state: string): { error: string } {
  if (state === "authentication_failed") return { error: "SHADOWCORE rejected the service or device credentials. Ask the SHADOWCORE administrator to verify enrollment, account binding, expiry, revocation, or key rotation." }
  if (state === "permission_denied") return { error: "The enrolled WHITE HACKER device lacks permission for this operation." }
  return { error: state }
}

async function parseBody(request: NextRequest): Promise<Record<string, unknown>> {
  const raw = await request.text()
  if (raw.length > 40_000) throw new Error("Learning request is too large.")
  try {
    const body = JSON.parse(raw) as unknown
    if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Error()
    return body as Record<string, unknown>
  } catch { throw new Error("Invalid learning request.") }
}

function readyCredential() {
  const configured = readFx1DeviceConfiguration()
  return configured.state === "configured" ? configured : null
}

export async function GET(request: NextRequest) {
  if (!sameOrigin(request) || !isAdminRequestAuthenticated(request)) return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  const config = readFx1DeviceConfiguration()
  if (config.state !== "configured") return NextResponse.json({ error: `WHITE HACKER device credentials are ${config.state}; ask a SHADOWCORE administrator to enroll or repair this device.` }, { status: 503, headers: noStore })
  const result = await callShadowcoreLearning("learning/read", { ...config.credential })
  if (result.state === "not_configured") return NextResponse.json({ error: "SHADOWCORE service integration is not configured." }, { status: 503, headers: noStore })
  if (result.state !== "response") return NextResponse.json(configurationError(result.state), { status: result.state === "permission_denied" ? 403 : result.state === "authentication_failed" ? 502 : 503, headers: noStore })
  return NextResponse.json(result.payload, { status: result.status, headers: noStore })
}

export async function POST(request: NextRequest) {
  if (!sameOrigin(request) || !isAdminRequestAuthenticated(request)) return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  let body: Record<string, unknown>
  try { body = await parseBody(request) } catch (error) { return NextResponse.json({ error: error instanceof Error ? error.message : "Invalid request." }, { status: 400, headers: noStore }) }
  const config = readyCredential()
  if (!config) {
    const state = readFx1DeviceConfiguration().state
    return NextResponse.json({ error: `WHITE HACKER device credentials are ${state}; ask a SHADOWCORE administrator to enroll or repair this device.` }, { status: 503, headers: noStore })
  }
  const action = typeof body.action === "string" ? body.action : ""
  const endpoints = {
    lesson: "learning/records/lesson",
    instruction: "learning/records/instruction",
    observation: "learning/observations",
    feedback: "learning/feedback",
    "brain-query": "brain/query",
  } as const
  if (!(action in endpoints)) return NextResponse.json({ error: "Unsupported learning action." }, { status: 400, headers: noStore })
  const endpoint = endpoints[action as keyof typeof endpoints]
  const payload = { ...body, ...config.credential, ...(action === "brain-query" ? { requestId: randomUUID() } : {}) }
  const result = await callShadowcoreLearning(endpoint, payload)
  if (result.state === "not_configured") return NextResponse.json({ error: "SHADOWCORE service integration is not configured." }, { status: 503, headers: noStore })
  if (result.state !== "response") return NextResponse.json(configurationError(result.state), { status: result.state === "permission_denied" ? 403 : result.state === "authentication_failed" ? 502 : 503, headers: noStore })
  return NextResponse.json(result.payload, { status: result.status, headers: noStore })
}
