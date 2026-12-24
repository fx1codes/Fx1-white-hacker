import { NextRequest, NextResponse } from "next/server.js"
import { isAdminRequestAuthenticated } from "../../../../lib/admin-session.ts"
import { fetchShadowcoreStatus, type ShadowcoreStatus } from "../../../../lib/shadowcore-client.ts"

const noStore = { "Cache-Control": "no-store" }

function isSameOrigin(request: NextRequest): boolean {
  const origin = request.headers.get("origin")
  if (origin) {
    try {
      return new URL(origin).origin === request.nextUrl.origin
    } catch {
      return false
    }
  }
  return request.headers.get("sec-fetch-site") === "same-origin"
}

function resultStatus(state: ShadowcoreStatus["state"]): number {
  if (state === "verified" || state === "stale") return 200
  if (state === "authentication_failed") return 502
  return 503
}

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) {
    return NextResponse.json({ error: "Same-origin requests only." }, { status: 403, headers: noStore })
  }

  if (!(await isAdminRequestAuthenticated(request))) {
    return NextResponse.json({ error: "Administrator authentication required." }, { status: 401, headers: noStore })
  }

  const result = await fetchShadowcoreStatus()
  return NextResponse.json(result, {
    status: resultStatus(result.state),
    headers: noStore,
  })
}
