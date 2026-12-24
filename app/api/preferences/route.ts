import { NextRequest } from "next/server.js"
import { isSameOrigin, json, readJsonObject, requireOwner } from "../../../lib/api-helpers.ts"
import { getPreferences, savePreferences } from "../../../lib/workstation-store.ts"

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  try {
    return json({ preferences: await getPreferences(auth.owner.email) })
  } catch {
    return json({ error: "Preferences are temporarily unavailable." }, 503)
  }
}

export async function PUT(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const body = await readJsonObject(request, 2_048)
  if (!body.ok) return body.response
  try {
    return json({ preferences: await savePreferences(auth.owner.email, body.value) })
  } catch {
    return json({ error: "Preferences are temporarily unavailable." }, 503)
  }
}
