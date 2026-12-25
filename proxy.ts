import { NextRequest, NextResponse } from "next/server"
import { ADMIN_COOKIE, verifyAdminSession } from "./lib/admin-session"

export async function proxy(request: NextRequest) {
  const token = request.cookies.get(ADMIN_COOKIE)?.value
  if (!(await verifyAdminSession(token))) {
    const loginUrl = new URL("/admin-login", request.url)
    loginUrl.searchParams.set("next", request.nextUrl.pathname)
    return NextResponse.redirect(loginUrl)
  }
}

export const config = {
  matcher: ["/"],
}
