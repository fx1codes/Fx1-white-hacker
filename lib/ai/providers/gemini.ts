import type { ModelDefinition, ProviderName } from "@/lib/ai/model-registry";

export type ProviderHealth = {
  provider: ProviderName;
  available: boolean;
  status: "ready" | "missing_key" | "offline";
  reason?: string;
};

export async function checkGeminiHealth(): Promise<ProviderHealth> {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    return {
      provider: "gemini",
      available: false,
      status: "missing_key",
      reason: "Gemini API credentials are not configured.",
    };
  }

  return {
    provider: "gemini",
    available: true,
    status: "ready",
  };
}

export function getGeminiModels(): ModelDefinition[] {
  return [
    {
      id: "gemini-1.5-pro",
      provider: "gemini",
      label: "Gemini 1.5 Pro",
      local: false,
      contextWindow: 1000000,
      capabilities: ["chat", "reasoning", "code"],
      requiresApiKey: true,
    },
  ];
}

export function buildGeminiResponse(prompt: string): string {
  return [
    "Gemini provider selected.",
    "The gateway normalizes provider status before returning a result.",
    "",
    `Analysis target: ${prompt}`,
    "",
    "Recommended response pattern:",
    "- separate facts from assumptions",
    "- review authorization, exposure, and controls before recommending actions",
    "- document any caveats and follow-up validation steps",
  ].join("\n");
}
