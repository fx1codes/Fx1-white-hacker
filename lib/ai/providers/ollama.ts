import type { ModelDefinition, ProviderName } from "../model-registry.ts";

export type ProviderHealth = {
  provider: ProviderName;
  available: boolean;
  status: "ready" | "missing_key" | "offline";
  reason?: string;
};

export async function checkOllamaHealth(env: Record<string, string | undefined> = process.env): Promise<ProviderHealth> {
  try {
    if (typeof window !== "undefined") {
      return {
        provider: "ollama",
        available: true,
        status: "ready",
      };
    }
    const baseUrl = new URL(env.OLLAMA_BASE_URL?.trim() || "http://127.0.0.1:11434");
    if (baseUrl.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]", "::1"].includes(baseUrl.hostname)) {
      return {
        provider: "ollama",
        available: false,
        status: "offline",
        reason: "Ollama is restricted to loopback HTTP.",
      };
    }
    const response = await fetch(new URL("/api/tags", baseUrl), {
      cache: "no-store",
      signal: AbortSignal.timeout(2_000),
    });
    if (!response.ok) throw new Error("Ollama health check failed.");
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
