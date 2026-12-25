import { NextRequest } from "next/server.js"
import { UUID_PATTERN, isSameOrigin, json, requireOwner } from "../../../../../lib/api-helpers.ts"
import { getDeviceDiagnostics } from "../../../../../lib/workstation-store.ts"

type RouteContext = { params: Promise<{ id: string }> }

export async function GET(request: NextRequest, context: RouteContext) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const { id } = await context.params
  if (!UUID_PATTERN.test(id)) return json({ error: "Device not found." }, 404)
  try {
    const diagnostics = await getDeviceDiagnostics(auth.owner.email, id)
    if (!diagnostics) return json({ error: "Device not found." }, 404)
    return json(diagnostics)
  } catch {
    return json({ error: "Device registry is temporarily unavailable." }, 503)
  }
}
