import { NextRequest } from "next/server.js"
import { UUID_PATTERN, isSameOrigin, json, readJsonObject, requireOwner } from "../../../../../lib/api-helpers.ts"
import { appendMessages, getConversation, type AppendMessageInput } from "../../../../../lib/workstation-store.ts"

type RouteContext = { params: Promise<{ id: string }> }

function optionalString(value: unknown, max: number): string | null | undefined {
  if (value === undefined || value === null) return null
  if (typeof value !== "string" || value.length > max) return undefined
  return value
}

export async function POST(request: NextRequest, context: RouteContext) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const { id } = await context.params
  if (!UUID_PATTERN.test(id)) return json({ error: "Conversation not found." }, 404)

  const body = await readJsonObject(request, 40_000)
  if (!body.ok) return body.response
  const rawMessages = body.value.messages
  if (!Array.isArray(rawMessages) || rawMessages.length < 1 || rawMessages.length > 4) {
    return json({ error: "Provide 1–4 messages to append." }, 400)
  }
  const messages: AppendMessageInput[] = []
  for (const item of rawMessages) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return json({ error: "Invalid message entry." }, 400)
    const record = item as Record<string, unknown>
    const role = record.role === "assistant" ? "assistant" : record.role === "user" ? "user" : null
    if (!role) return json({ error: "Message role must be user or assistant." }, 400)
    if (typeof record.content !== "string" || !record.content.trim() || record.content.length > 12_000) {
      return json({ error: "Message content must be 1–12000 characters." }, 400)
    }
    const backend = optionalString(record.backend, 60)
    const provider = optionalString(record.provider, 80)
    const model = optionalString(record.model, 120)
    const requestId = optionalString(record.requestId, 120)
    if (backend === undefined || provider === undefined || model === undefined || requestId === undefined) {
      return json({ error: "Message metadata is invalid." }, 400)
    }
    messages.push({ role, content: record.content, backend, provider, model, requestId })
  }

  try {
    const saved = await appendMessages(auth.owner.email, id, messages)
    if (!saved) return json({ error: "Conversation not found or messages were rejected." }, 400)
    const conversation = await getConversation(auth.owner.email, id)
    return json({ messages: saved, conversation }, 201)
  } catch {
    return json({ error: "Conversation history is temporarily unavailable." }, 503)
  }
}
