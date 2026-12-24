import { buildContextWindow, summarizeConversation, type ChatMessage } from "./context.ts";
import {
  getModelDefinition,
  inferPreferredModel,
  type ModelDefinition,
  type ProviderName,
} from "./model-registry.ts";
import { evaluateRequestPermissions } from "./permissions.ts";
import { checkOllamaHealth, type ProviderHealth } from "./providers/ollama.ts";

export type RouterRequest = {
  messages: ChatMessage[];
  provider?: ProviderName | "auto";
  model?: string;
  localOnly?: boolean;
  allowFallback?: boolean;
  env?: Record<string, string | undefined>;
  fetcher?: typeof fetch;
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
  if (localOnly) return "ollama";
  if (provider && provider !== "auto") return provider;
  return "openai";
}

async function healthCheck(provider: ProviderName, env: Record<string, string | undefined> = process.env): Promise<ProviderHealth> {
  switch (provider) {
    case "openai":
      return env.OPENAI_API_KEY?.trim()
        ? { provider, available: true, status: "ready" as const }
        : { provider, available: false, status: "missing_key" as const, reason: "OpenAI credentials are not configured." };
    case "anthropic":
      return env.ANTHROPIC_API_KEY?.trim()
        ? { provider, available: true, status: "ready" as const }
        : { provider, available: false, status: "missing_key" as const, reason: "Anthropic credentials are not configured." };
    case "gemini":
      return env.GEMINI_API_KEY?.trim()
        ? { provider, available: true, status: "ready" as const }
        : { provider, available: false, status: "missing_key" as const, reason: "Gemini credentials are not configured." };
    case "ollama":
      return checkOllamaHealth(env);
    default:
      return { provider, available: true, status: "ready" };
  }
}

async function providerResponse(
  prompt: string,
  provider: ProviderName,
  model: string,
  env: Record<string, string | undefined>,
  fetcher: typeof fetch,
  context = "",
): Promise<string> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 20_000);
  const contextualPrompt = context
    ? `Conversation context:\n${context}\n\nCurrent request:\n${prompt}`
    : prompt;
  try {
  switch (provider) {
    case "openai":
      if (!env.OPENAI_API_KEY?.trim()) throw new Error("OpenAI credentials are not configured.");
      const openAiResponse = await fetcher("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.OPENAI_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          model,
          messages: [{ role: "system", content: "Provide cautious, evidence-based defensive security guidance." }, { role: "user", content: contextualPrompt }],
          max_tokens: 700,
        }),
        cache: "no-store",
        signal: controller.signal,
      });
      if (!openAiResponse.ok) throw new Error("OpenAI request failed.");
      const openAiPayload = await openAiResponse.json() as { choices?: Array<{ message?: { content?: string } }> };
      const openAiText = openAiPayload.choices?.[0]?.message?.content?.trim();
      if (!openAiText) throw new Error("OpenAI returned no usable response.");
      return openAiText;
    case "anthropic":
      if (!env.ANTHROPIC_API_KEY?.trim()) throw new Error("Anthropic credentials are not configured.");
      const anthropicResponse = await fetcher("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "x-api-key": env.ANTHROPIC_API_KEY,
          "anthropic-version": "2023-06-01",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          model,
          max_tokens: 700,
          system: context
            ? `Provide cautious, evidence-based defensive security guidance.\n\nConversation context:\n${context}`
            : "Provide cautious, evidence-based defensive security guidance.",
          messages: [{ role: "user", content: prompt }],
        }),
        cache: "no-store",
        signal: controller.signal,
      });
      if (!anthropicResponse.ok) throw new Error("Anthropic request failed.");
      const anthropicPayload = await anthropicResponse.json() as { content?: Array<{ type?: string; text?: string }> };
      const anthropicText = anthropicPayload.content?.find((part) => part.type === "text")?.text?.trim();
      if (!anthropicText) throw new Error("Anthropic returned no usable response.");
      return anthropicText;
    case "gemini":
      if (!env.GEMINI_API_KEY?.trim()) throw new Error("Gemini credentials are not configured.");
      const geminiResponse = await fetcher(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-goog-api-key": env.GEMINI_API_KEY },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: context
              ? `Provide cautious, evidence-based defensive security guidance.\n\nConversation context:\n${context}`
              : "Provide cautious, evidence-based defensive security guidance." }] },
            contents: [{ role: "user", parts: [{ text: prompt }] }],
            generationConfig: { maxOutputTokens: 700 },
          }),
          cache: "no-store",
          signal: controller.signal,
        },
      );
      if (!geminiResponse.ok) throw new Error("Gemini request failed.");
      const geminiPayload = await geminiResponse.json() as { candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }> };
      const geminiText = geminiPayload.candidates?.[0]?.content?.parts?.map((part) => part.text ?? "").join("").trim();
      if (!geminiText) throw new Error("Gemini returned no usable response.");
      return geminiText;
    case "ollama":
      let baseUrl: URL;
      try {
        baseUrl = new URL(env.OLLAMA_BASE_URL?.trim() || "http://127.0.0.1:11434");
      } catch {
        throw new Error("Ollama base URL is invalid.");
      }
      if (baseUrl.protocol !== "http:" || !["127.0.0.1", "localhost", "[::1]", "::1"].includes(baseUrl.hostname) ||
          baseUrl.username || baseUrl.password || baseUrl.search || baseUrl.hash) {
        throw new Error("Ollama is restricted to loopback HTTP.");
      }
      const ollamaResponse = await fetcher(new URL("/api/chat", baseUrl), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model,
          stream: false,
          messages: [
            { role: "system", content: context
              ? `Provide cautious, evidence-based defensive security guidance.\n\nConversation context:\n${context}`
              : "Provide cautious, evidence-based defensive security guidance." },
            { role: "user", content: prompt },
          ],
        }),
        cache: "no-store",
        redirect: "error",
        signal: controller.signal,
      });
      if (!ollamaResponse.ok) throw new Error("Ollama request failed.");
      const ollamaPayload = await ollamaResponse.json() as { message?: { content?: string } };
      const ollamaText = ollamaPayload.message?.content?.trim();
      if (!ollamaText) throw new Error("Ollama returned no usable response.");
      return ollamaText;
    default:
      throw new Error(`Unsupported AI provider: ${provider}`);
  }
  } catch (error) {
    if (controller.signal.aborted) throw new Error("The AI provider request timed out.");
    if (error instanceof TypeError) throw new Error(`The ${provider} provider could not be reached from this server.`);
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

export async function routeRequest(request: RouterRequest): Promise<RouterResponse> {
  const localOnly = request.localOnly ?? false;
  const allowFallback = request.allowFallback ?? !localOnly;
  const selectedProvider = normalizeProvider(request.provider, localOnly);

  const prompt = request.messages.at(-1)?.content ?? "Security operations overview";
  const selectedModel = request.model
    ? getModelDefinition(selectedProvider, request.model)
    : inferPreferredModel(localOnly, selectedProvider);

  if (!selectedModel) {
    throw new Error(
      `Model "${request.model}" is not available for provider "${selectedProvider}".`,
    );
  }

  const evaluation = evaluateRequestPermissions(prompt, selectedProvider, selectedModel.id, localOnly);
  if (!evaluation.allowed) {
    throw new Error(evaluation.reason);
  }

  const env = request.env ?? process.env;
  const providerHealth = await healthCheck(selectedProvider, env);
  if (!providerHealth.available && !allowFallback) {
    throw new Error(
      providerHealth.reason ?? `Selected model ${selectedProvider}/${selectedModel.id} is unavailable and no fallback is allowed.`,
    );
  }

  let finalProvider = selectedProvider;
  let finalModel = selectedModel;

  if (!providerHealth.available && allowFallback) {
    const fallbackHealth = selectedProvider === "ollama" ? providerHealth : await healthCheck("ollama", env);
    if (!fallbackHealth.available) {
      throw new Error(
        providerHealth.reason ?? `Selected model ${selectedProvider}/${selectedModel.id} is unavailable and no local fallback is reachable.`,
      );
    }
    finalProvider = "ollama";
    finalModel = inferPreferredModel(true);
  }

  const context = buildContextWindow(request.messages);
  const content = await providerResponse(
    prompt,
    finalProvider,
    finalModel.id,
    request.env ?? process.env,
    request.fetcher ?? fetch,
    request.messages.length > 1 ? context : "",
  );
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
        id: "claude-sonnet-5-5",
        provider: "anthropic",
        label: "Claude Sonnet 5.5",
        local: false,
        contextWindow: 200000,
        capabilities: ["chat", "analysis", "code"],
        requiresApiKey: true,
      },
    ],
    gemini: [
      {
        id: "gemini-4-hydrogen",
        provider: "gemini",
        label: "Gemini 4 Hydrogen",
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
