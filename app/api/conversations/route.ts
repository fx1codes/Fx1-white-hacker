import { NextRequest } from "next/server.js"
import { isSameOrigin, json, readJsonObject, requireOwner } from "../../../lib/api-helpers.ts"
import { createConversation, listConversations } from "../../../lib/workstation-store.ts"

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  try {
    return json({ conversations: await listConversations(auth.owner.email) })
  } catch {
    return json({ error: "Conversation history is temporarily unavailable." }, 503)
  }
}

export async function POST(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const body = await readJsonObject(request, 2_048)
  if (!body.ok) return body.response
  try {
    const conversation = await createConversation(auth.owner.email, body.value.title)
    return json({ conversation }, 201)
  } catch {
    return json({ error: "Conversation history is temporarily unavailable." }, 503)
  }
}
