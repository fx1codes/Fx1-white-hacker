export type ProviderName = "openai" | "anthropic" | "gemini" | "ollama";

export type ModelDefinition = {
  id: string;
  provider: ProviderName;
  label: string;
  local: boolean;
  contextWindow: number;
  capabilities: string[];
  requiresApiKey?: boolean;
};

export const MODEL_REGISTRY: Record<ProviderName, ModelDefinition[]> = {
  openai: [
    {
      id: "gpt-4o-mini",
      provider: "openai",
      label: "GPT-4o Mini",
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
      capabilities: ["chat", "vision", "code", "analysis"],
      requiresApiKey: true,
    },
  ],
  anthropic: [
    {
      id: "claude-sonnet-5",
      provider: "anthropic",
      label: "Claude Sonnet 5",
      local: false,
      contextWindow: 200000,
      capabilities: ["chat", "analysis", "code"],
      requiresApiKey: true,
    },
  ],
  gemini: [
    {
      id: "gemini-3.8-flash",
      provider: "gemini",
      label: "Gemini 3.8 Flash",
      local: false,
      contextWindow: 1000000,
      capabilities: ["chat", "reasoning", "code"],
      requiresApiKey: true,
    },
  ],
  ollama: [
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
  ],
};

export function getModelDefinition(
  provider: ProviderName,
  modelId: string,
): ModelDefinition | undefined {
  return MODEL_REGISTRY[provider].find((model) => model.id === modelId);
}

export function inferPreferredModel(
  localOnly: boolean,
  provider?: ProviderName,
): ModelDefinition {
  if (localOnly) {
    return MODEL_REGISTRY.ollama[0];
  }
  if (provider) {
    return MODEL_REGISTRY[provider][0];
  }
  return MODEL_REGISTRY.openai[0];
}

export function listModelsForProvider(provider: ProviderName): ModelDefinition[] {
  return MODEL_REGISTRY[provider];
}
