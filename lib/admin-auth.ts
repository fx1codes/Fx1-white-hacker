import { cookies } from "next/headers"
import { ADMIN_COOKIE, getAdminSessionDetails, verifyAdminSession } from "./admin-session"

export * from "./admin-session"

export async function isAdminAuthenticated() {
  const jar = await cookies()
  return verifyAdminSession(jar.get(ADMIN_COOKIE)?.value)
}

export async function getCurrentAdminSession() {
  const jar = await cookies()
  return getAdminSessionDetails(jar.get(ADMIN_COOKIE)?.value)
}
