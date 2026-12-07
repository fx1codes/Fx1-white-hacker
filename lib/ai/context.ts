export type ChatMessage = {
  role: "user" | "assistant" | "system";
  content: string;
};

export function buildContextWindow(messages: ChatMessage[], maxTokens = 12_000): string {
  const summary: string[] = [];
  let tokens = 0;

  for (const message of messages.slice(-12)) {
    const chunk = `${message.role}: ${message.content}`;
    const size = Math.ceil(chunk.length / 4);
    if (tokens + size > maxTokens) {
      break;
    }
    summary.push(chunk);
    tokens += size;
  }

  return summary.join("\n\n");
}

export function summarizeConversation(messages: ChatMessage[]): string {
  const latestUser = [...messages].reverse().find((message) => message.role === "user");
  if (!latestUser) {
    return "Security operations overview";
  }
  return latestUser.content.slice(0, 120).trim();
}
