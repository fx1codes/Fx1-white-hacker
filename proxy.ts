import { NextRequest, NextResponse } from "next/server"
import { ADMIN_COOKIE, verifyAdminSession } from "./lib/admin-session"

export function proxy(request: NextRequest) {
  const token = request.cookies.get(ADMIN_COOKIE)?.value
  if (!verifyAdminSession(token)) {
    return NextResponse.redirect(new URL("/admin-login", request.url))
  }
}

export const config = {
  matcher: ["/"],
}
