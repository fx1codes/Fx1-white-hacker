import type { ModelDefinition, ProviderName } from "../model-registry.ts";

export type ProviderHealth = {
  provider: ProviderName;
  available: boolean;
  status: "ready" | "missing_key" | "offline";
  reason?: string;
};

export async function checkAnthropicHealth(): Promise<ProviderHealth> {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    return {
      provider: "anthropic",
      available: false,
      status: "missing_key",
      reason: "Anthropic API credentials are not configured.",
    };
  }

  return {
    provider: "anthropic",
    available: true,
    status: "ready",
  };
}

export function getAnthropicModels(): ModelDefinition[] {
  return [
    {
      id: "claude-sonnet-5-5",
      provider: "anthropic",
      label: "Claude Sonnet 5.5",
      local: false,
      contextWindow: 200000,
      capabilities: ["chat", "analysis", "code"],
      requiresApiKey: true,
    },
  ];
}

export function buildAnthropicResponse(prompt: string): string {
  return [
    "Anthropic provider selected.",
    "This route is configured for a provider-aware response flow with explicit model checks.",
    "",
    `Prompt summary: ${prompt}`,
    "",
    "Operational guidance:",
    "- validate the environment before recommending exploit tooling",
    "- prefer evidence-backed remediation steps",
    "- keep investigations inside authorization and scope boundaries",
  ].join("\n");
}
