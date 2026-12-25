import { NextRequest, NextResponse } from "next/server.js"
import { isAdminRequestAuthenticated } from "../../../../lib/admin-session.ts"

const ENGINE_HEALTH_URL = "http://127.0.0.1:8765/api/v1/health"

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

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) {
    return NextResponse.json(
      { detail: "Same-origin requests only." },
      { status: 403, headers: { "Cache-Control": "no-store" } },
    )
  }

  if (!(await isAdminRequestAuthenticated(request))) {
    return NextResponse.json(
      { error: "Administrator authentication required." },
      { status: 401, headers: { "Cache-Control": "no-store" } },
    )
  }

  const token = process.env.FX1_LOCAL_API_TOKEN
  if (!token || token.toLowerCase().startsWith("replace-with-")) {
    return NextResponse.json(
      { detail: "The local engine token is not configured in the server environment." },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    )
  }

  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const response = await fetch(ENGINE_HEALTH_URL, {
        headers: { Authorization: `Bearer ${token}` },
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(2_500),
      })
      if (response.status >= 500 && attempt === 0) {
        await new Promise((resolve) => setTimeout(resolve, 250))
        continue
      }

      const body = await response.arrayBuffer()
      return new NextResponse(body, {
        status: response.status,
        headers: {
          "Content-Type": response.headers.get("content-type") ?? "application/json",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      })
    } catch {
      if (attempt === 0) {
        await new Promise((resolve) => setTimeout(resolve, 250))
        continue
      }
      return NextResponse.json(
        { detail: "Local engine is unavailable after two connection attempts." },
        { status: 503, headers: { "Cache-Control": "no-store" } },
      )
    }
  }

  return NextResponse.json(
    { detail: "Local engine is unavailable after two connection attempts." },
    { status: 503, headers: { "Cache-Control": "no-store" } },
  )
}
