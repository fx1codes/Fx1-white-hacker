import { NextRequest, NextResponse } from "next/server.js"
import { isAdminRequestAuthenticated } from "../../../../lib/admin-session.ts"

const ENGINE_BASE_URL = "http://127.0.0.1:8765/api/v1/email-security"
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const MAX_BODY_BYTES = 40_000

type RouteContext = {
  params: Promise<{ path: string[] }>
}

function isAllowedPath(method: string, path: string[]): boolean {
  if (method === "POST") {
    return (
      (path.length === 2 && path[0] === "domains" && path[1] === "assess") ||
      (path.length === 1 && path[0] === "simulations") ||
      (path.length === 2 && path[0] === "headers" && path[1] === "analyze")
    )
  }
  if (method === "GET") {
    return (
      (path.length === 1 && path[0] === "history") ||
      (path.length === 2 && path[0] === "reports" && UUID_PATTERN.test(path[1]))
    )
  }
  return false
}

async function proxy(request: NextRequest, context: RouteContext) {
  const origin = request.headers.get("origin")
  const fetchSite = request.headers.get("sec-fetch-site")
  let validOrigin = false
  if (origin) {
    try {
      validOrigin = new URL(origin).origin === request.nextUrl.origin
    } catch {
      validOrigin = false
    }
  }
  if ((!origin && fetchSite !== "same-origin") || (origin && !validOrigin)) {
    return NextResponse.json({ detail: "Same-origin requests only." }, { status: 403 })
  }

  if (!(await isAdminRequestAuthenticated(request))) {
    return NextResponse.json(
      { error: "Administrator authentication required." },
      { status: 401, headers: { "Cache-Control": "no-store" } },
    )
  }

  const { path } = await context.params
  if (!isAllowedPath(request.method, path)) {
    return NextResponse.json({ detail: "Email security route not found." }, { status: 404 })
  }

  const token = process.env.FX1_LOCAL_API_TOKEN
  if (!token || token.toLowerCase().startsWith("replace-with-")) {
    return NextResponse.json(
      { detail: "The local engine token is not configured in the server environment." },
      { status: 503 },
    )
  }

  let body: string | undefined
  if (request.method === "POST") {
    const rawContentLength = request.headers.get("content-length")
    const contentLength = rawContentLength === null ? null : Number(rawContentLength)
    if (contentLength !== null && (!Number.isSafeInteger(contentLength) || contentLength < 0)) {
      return NextResponse.json({ detail: "Invalid content length." }, { status: 400 })
    }
    if (contentLength !== null && contentLength > MAX_BODY_BYTES) {
      return NextResponse.json({ detail: "Request body is too large." }, { status: 413 })
    }
    if (!request.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
      return NextResponse.json({ detail: "JSON content is required." }, { status: 415 })
    }
    const reader = request.body?.getReader()
    if (!reader) {
      return NextResponse.json({ detail: "A request body is required." }, { status: 400 })
    }
    const chunks: Uint8Array[] = []
    let totalBytes = 0
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      totalBytes += value.byteLength
      if (totalBytes > MAX_BODY_BYTES) {
        await reader.cancel()
        return NextResponse.json({ detail: "Request body is too large." }, { status: 413 })
      }
      chunks.push(value)
    }
    const combined = new Uint8Array(totalBytes)
    let offset = 0
    for (const chunk of chunks) {
      combined.set(chunk, offset)
      offset += chunk.byteLength
    }
    body = new TextDecoder().decode(combined)
    if (contentLength !== null && totalBytes !== contentLength) {
      return NextResponse.json({ detail: "Content length does not match the request body." }, { status: 400 })
    }
    if (!body) {
      return NextResponse.json({ detail: "A request body is required." }, { status: 400 })
    }
  }

  const query = path[0] === "reports" ? request.nextUrl.searchParams.toString() : ""
  const target = `${ENGINE_BASE_URL}/${path.map(encodeURIComponent).join("/")}${query ? `?${query}` : ""}`
  try {
    const upstream = await fetch(target, {
      method: request.method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(45_000),
    })
    const responseBody = await upstream.arrayBuffer()
    return new NextResponse(responseBody, {
      status: upstream.status,
      headers: {
        "Content-Type": upstream.headers.get("content-type") ?? "application/json",
        ...(upstream.headers.get("content-disposition")
          ? { "Content-Disposition": upstream.headers.get("content-disposition")! }
          : {}),
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    })
  } catch (error) {
    console.error("Email security engine request failed", error)
    return NextResponse.json(
      { detail: "The local email security engine is unavailable or timed out." },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    )
  }
}

export async function GET(request: NextRequest, context: RouteContext) {
  return proxy(request, context)
}

export async function POST(request: NextRequest, context: RouteContext) {
  return proxy(request, context)
}
