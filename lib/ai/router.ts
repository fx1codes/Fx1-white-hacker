import { buildContextWindow, summarizeConversation, type ChatMessage } from "@/lib/ai/context";
import {
  getModelDefinition,
  inferPreferredModel,
  type ModelDefinition,
  type ProviderName,
} from "@/lib/ai/model-registry";
import { evaluateRequestPermissions } from "@/lib/ai/permissions";
import { buildAnthropicResponse, checkAnthropicHealth } from "@/lib/ai/providers/anthropic";
import { buildGeminiResponse, checkGeminiHealth } from "@/lib/ai/providers/gemini";
import { buildOllamaResponse, checkOllamaHealth } from "@/lib/ai/providers/ollama";
import { buildOpenAIResponse, checkOpenAIHealth } from "@/lib/ai/providers/openai";

export type RouterRequest = {
  messages: ChatMessage[];
  provider?: ProviderName | "auto";
  model?: string;
  localOnly?: boolean;
  allowFallback?: boolean;
};

export type RouterResponse = {
  provider: ProviderName;
  model: string;
  content: string;
  localOnly: boolean;
  context: string;
  reason: string;
  usage: {
    inputTokens: number;
    outputTokens: number;
  };
};

function normalizeProvider(provider: ProviderName | "auto" | undefined, localOnly: boolean): ProviderName {
  if (provider && provider !== "auto") return provider;
  return localOnly ? "ollama" : "openai";
}

async function healthCheck(provider: ProviderName) {
  switch (provider) {
    case "openai":
      return checkOpenAIHealth();
    case "anthropic":
      return checkAnthropicHealth();
    case "gemini":
      return checkGeminiHealth();
    case "ollama":
      return checkOllamaHealth();
    default:
      return { provider, available: true, status: "ready" };
  }
}

function providerResponse(prompt: string, provider: ProviderName): string {
  switch (provider) {
    case "openai":
      return buildOpenAIResponse(prompt);
    case "anthropic":
      return buildAnthropicResponse(prompt);
    case "gemini":
      return buildGeminiResponse(prompt);
    case "ollama":
      return buildOllamaResponse(prompt);
    default:
      return `Provider ${provider} responded with general defensive analysis guidance.`;
  }
}

export async function routeRequest(request: RouterRequest): Promise<RouterResponse> {
  const localOnly = request.localOnly ?? false;
  const allowFallback = request.allowFallback ?? !localOnly;
  const selectedProvider = normalizeProvider(request.provider, localOnly);

  const prompt = request.messages.at(-1)?.content ?? "Security operations overview";
  const modelId = request.model ?? inferPreferredModel(localOnly).id;
  const selectedModel = getModelDefinition(selectedProvider, modelId) ?? inferPreferredModel(localOnly);

  const evaluation = evaluateRequestPermissions(prompt, selectedProvider, selectedModel.id, localOnly);
  if (!evaluation.allowed) {
    throw new Error(evaluation.reason);
  }

  const providerHealth = await healthCheck(selectedProvider);
  if (!providerHealth.available && !allowFallback) {
    throw new Error(
      `Selected model ${selectedProvider}/${selectedModel.id} is unavailable and no fallback is allowed.`,
    );
  }

  let finalProvider = selectedProvider;
  let finalModel = selectedModel;

  if (!providerHealth.available && allowFallback) {
    finalProvider = "ollama";
    finalModel = inferPreferredModel(true);
  }

  const context = buildContextWindow(request.messages);
  const content = providerResponse(prompt, finalProvider);
  const usage = {
    inputTokens: Math.max(260, Math.round(prompt.length / 4)),
    outputTokens: Math.max(180, Math.round(content.length / 5)),
  };

  return {
    provider: finalProvider,
    model: finalModel.id,
    content: `${content}\n\nContext summary: ${summarizeConversation(request.messages)}`,
    localOnly: finalProvider === "ollama",
    context,
    reason: evaluation.reason,
    usage,
  };
}

export async function checkProviderHealth(provider: ProviderName) {
  return healthCheck(provider);
}

export function listSupportedModels(): Record<ProviderName, ModelDefinition[]> {
  return {
    openai: [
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
    ],
    anthropic: [
      {
        id: "claude-3-5-sonnet",
        provider: "anthropic",
        label: "Claude 3.5 Sonnet",
        local: false,
        contextWindow: 200000,
        capabilities: ["chat", "analysis", "code"],
        requiresApiKey: true,
      },
    ],
    gemini: [
      {
        id: "gemini-1.5-pro",
        provider: "gemini",
        label: "Gemini 1.5 Pro",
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
    ],
  };
}
