import { NextRequest, NextResponse } from "next/server.js"
import { ADMIN_COOKIE, verifyAdminSession } from "./lib/admin-session.ts"
import {
  CSP_HEADER,
  CSP_NONCE_HEADER,
  buildContentSecurityPolicy,
  createCspNonce,
} from "./lib/content-security-policy.ts"

export async function proxy(request: NextRequest) {
  const nonce = createCspNonce()
  const contentSecurityPolicy = buildContentSecurityPolicy(nonce, {
    development: process.env.NODE_ENV === "development",
  })

  const requestHeaders = new Headers(request.headers)
  requestHeaders.set(CSP_NONCE_HEADER, nonce)
  requestHeaders.set(CSP_HEADER, contentSecurityPolicy)

  if (request.nextUrl.pathname === "/") {
    const token = request.cookies.get(ADMIN_COOKIE)?.value
    if (!(await verifyAdminSession(token))) {
      const loginUrl = new URL("/admin-login", request.url)
      loginUrl.searchParams.set("next", request.nextUrl.pathname)
      const redirect = NextResponse.redirect(loginUrl)
      redirect.headers.set(CSP_HEADER, contentSecurityPolicy)
      return redirect
    }
  }

  const response = NextResponse.next({ request: { headers: requestHeaders } })
  response.headers.set(CSP_HEADER, contentSecurityPolicy)
  return response
}

export const config = {
  matcher: [
    {
      // Pages only: API responses are JSON and static assets do not need a CSP header.
      source: "/((?!api|_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
}
