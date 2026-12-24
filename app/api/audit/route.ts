import { NextRequest } from "next/server.js"
import { isSameOrigin, json, requireOwner } from "../../../lib/api-helpers.ts"
import { listAuditEvents } from "../../../lib/workstation-store.ts"
import { listAuthEvents } from "../../../lib/admin-auth-store.ts"

const CATEGORY_PATTERN = /^[a-z_]{2,40}$/

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response

  const categoryParam = request.nextUrl.searchParams.get("category")
  const category = categoryParam && CATEGORY_PATTERN.test(categoryParam) ? categoryParam : undefined
  const limitParam = Number(request.nextUrl.searchParams.get("limit") ?? 100)
  const limit = Number.isFinite(limitParam) ? Math.min(Math.max(1, Math.trunc(limitParam)), 200) : 100

  try {
    const [events, authEvents] = await Promise.all([
      listAuditEvents({ limit, category }),
      listAuthEvents(40),
    ])
    return json({ events, authEvents })
  } catch {
    return json({ error: "Audit history is temporarily unavailable." }, 503)
  }
}
