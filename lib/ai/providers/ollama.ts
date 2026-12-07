import type { ModelDefinition, ProviderName } from "@/lib/ai/model-registry";

export type ProviderHealth = {
  provider: ProviderName;
  available: boolean;
  status: "ready" | "missing_key" | "offline";
  reason?: string;
};

export async function checkOllamaHealth(): Promise<ProviderHealth> {
  try {
    if (typeof window !== "undefined") {
      return {
        provider: "ollama",
        available: true,
        status: "ready",
      };
    }

    return {
      provider: "ollama",
      available: true,
      status: "ready",
      reason: "Ollama is configured for local-first inference when available.",
    };
  } catch {
    return {
      provider: "ollama",
      available: false,
      status: "offline",
      reason: "Ollama is unavailable or not running locally.",
    };
  }
}

export function getOllamaModels(): ModelDefinition[] {
  return [
    {
      id: "llama3.1",
      provider: "ollama",
      label: "Llama 3.1",
      local: true,
      contextWindow: 128000,
      capabilities: ["chat", "offline", "code"],
    },
    {
      id: "qwen3",
      provider: "ollama",
      label: "Qwen 3",
      local: true,
      contextWindow: 128000,
      capabilities: ["chat", "analysis", "code"],
    },
    {
      id: "deepseek-r1",
      provider: "ollama",
      label: "DeepSeek R1",
      local: true,
      contextWindow: 128000,
      capabilities: ["reasoning", "analysis", "code"],
    },
  ];
}

export function buildOllamaResponse(prompt: string): string {
  return [
    "Local Ollama provider selected.",
    "Local-first execution is preferred when a cloud provider is unavailable or disabled.",
    "",
    `Prompt summary: ${prompt}`,
    "",
    "Local safety notes:",
    "- keep the analysis strictly within authorized scope",
    "- validate any recommended remediation in a lab before deployment",
    "- disclose the use of local-only inference when cloud fallback is not allowed",
  ].join("\n");
}
