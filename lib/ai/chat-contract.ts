export type ValidatedChatMessage = { role: "user" | "assistant"; content: string };

export const MAX_CHAT_BODY_BYTES = 32_000;
const MAX_MESSAGES = 20;
const MAX_MESSAGE_CHARS = 8_000;

export function validateChatMessages(value: unknown): ValidatedChatMessage[] | null {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_MESSAGES) return null;
  const messages: ValidatedChatMessage[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return null;
    const message = item as Record<string, unknown>;
    if ((message.role !== "user" && message.role !== "assistant") || typeof message.content !== "string" ||
        !message.content.trim() || message.content.length > MAX_MESSAGE_CHARS) return null;
    messages.push({ role: message.role, content: message.content.trim() });
  }
  return messages.at(-1)?.role === "user" ? messages : null;
}

export function parseChatRequestBody(rawBody: string): { messages: ValidatedChatMessage[] } | null {
  if (new TextEncoder().encode(rawBody).byteLength > MAX_CHAT_BODY_BYTES) return null;
  let body: unknown;
  try { body = JSON.parse(rawBody); } catch { return null; }
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const messages = validateChatMessages((body as Record<string, unknown>).messages);
  return messages ? { messages } : null;
}
