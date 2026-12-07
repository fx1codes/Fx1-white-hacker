import type { ModelDefinition, ProviderName } from "@/lib/ai/model-registry";

export type ProviderHealth = {
  provider: ProviderName;
  available: boolean;
  status: "ready" | "missing_key" | "offline";
  reason?: string;
};

export async function checkOpenAIHealth(): Promise<ProviderHealth> {
  const apiKey = process.env.OPENAI_API_KEY;
  if (!apiKey) {
    return {
      provider: "openai",
      available: false,
      status: "missing_key",
      reason: "OpenAI API credentials are not configured.",
    };
  }

  return {
    provider: "openai",
    available: true,
    status: "ready",
  };
}

export function getOpenAIModels(): ModelDefinition[] {
  return [
    {
      id: "gpt-4.1-mini",
      provider: "openai",
      label: "GPT-4.1 Mini",
      local: false,
      contextWindow: 128000,
      capabilities: ["chat", "code", "analysis"],
      requiresApiKey: true,
    },
    {
      id: "gpt-4o",
      provider: "openai",
      label: "GPT-4o",
      local: false,
      contextWindow: 128000,
      capabilities: ["chat", "vision", "analysis"],
      requiresApiKey: true,
    },
  ];
}

export function buildOpenAIResponse(prompt: string): string {
  return [
    "OpenAI provider selected.",
    "The response path is intentionally provider-aware and respects the configured model and credentials.",
    "",
    `Request focus: ${prompt}`,
    "",
    "Recommended follow-up:",
    "- limit scope to authorized testing or defensive review",
    "- validate the exact system or workflow under review",
    "- confirm whether a local model is preferable for offline analysis",
  ].join("\n");
}
