import { NextRequest } from "next/server.js"
import { UUID_PATTERN, isSameOrigin, json, readJsonObject, requireOwner } from "../../../../lib/api-helpers.ts"
import { deleteConversation, getConversation, renameConversation } from "../../../../lib/workstation-store.ts"

type RouteContext = { params: Promise<{ id: string }> }

export async function GET(request: NextRequest, context: RouteContext) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const { id } = await context.params
  if (!UUID_PATTERN.test(id)) return json({ error: "Conversation not found." }, 404)
  try {
    const conversation = await getConversation(auth.owner.email, id)
    if (!conversation) return json({ error: "Conversation not found." }, 404)
    return json({ conversation })
  } catch {
    return json({ error: "Conversation history is temporarily unavailable." }, 503)
  }
}

export async function PATCH(request: NextRequest, context: RouteContext) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const { id } = await context.params
  if (!UUID_PATTERN.test(id)) return json({ error: "Conversation not found." }, 404)
  const body = await readJsonObject(request, 2_048)
  if (!body.ok) return body.response
  try {
    const conversation = await renameConversation(auth.owner.email, id, body.value.title)
    if (!conversation) return json({ error: "Title is required and the conversation must exist." }, 400)
    return json({ conversation })
  } catch {
    return json({ error: "Conversation history is temporarily unavailable." }, 503)
  }
}

export async function DELETE(request: NextRequest, context: RouteContext) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const { id } = await context.params
  if (!UUID_PATTERN.test(id)) return json({ error: "Conversation not found." }, 404)
  try {
    const deleted = await deleteConversation(auth.owner.email, id)
    if (!deleted) return json({ error: "Conversation not found." }, 404)
    return json({ deleted: true })
  } catch {
    return json({ error: "Conversation history is temporarily unavailable." }, 503)
  }
}
