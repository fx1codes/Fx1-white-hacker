import { NextRequest } from "next/server.js"
import { MODEL_REGISTRY, type ProviderName } from "../../../lib/ai/model-registry.ts"
import { checkOllamaHealth } from "../../../lib/ai/providers/ollama.ts"
import { fetchShadowcoreStatus } from "../../../lib/shadowcore-client.ts"
import { isSameOrigin, json, requireOwner } from "../../../lib/api-helpers.ts"

type ProviderReadiness = "ready" | "not_configured" | "unreachable" | "not_integrated" | "shadowcore_managed"

type ProviderView = {
  id: string
  label: string
  kind: "shadowcore" | "cloud" | "local"
  readiness: ProviderReadiness
  enabled: boolean
  models: string[]
  note: string
}

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response

  const [ollama, shadowcore] = await Promise.all([
    checkOllamaHealth(process.env),
    fetchShadowcoreStatus().catch(() => ({ state: "service_unavailable" as const })),
  ])

  const configured = (key: string) => Boolean(process.env[key]?.trim())
  const routerModels = (provider: ProviderName) => MODEL_REGISTRY[provider].map((model) => model.id)

  const providers: ProviderView[] = [
    {
      id: "shadowcore",
      label: "SHADOWCORE BRAIN",
      kind: "shadowcore",
      readiness: shadowcore.state === "verified" ? "ready" : shadowcore.state === "not_configured" ? "not_configured" : "unreachable",
      enabled: shadowcore.state === "verified",
      models: ["selected-by-shadowcore"],
      note: shadowcore.state === "verified"
        ? "Signed service connection verified. BRAIN selects its own provider (gemini, openai, anthropic, cerebras, ollama or deterministic)."
        : "Signed service connection is not available; the AI workstation falls back to the WHITE HACKER providers below when allowed.",
    },
    {
      id: "openai",
      label: "OpenAI",
      kind: "cloud",
      readiness: configured("OPENAI_API_KEY") ? "ready" : "not_configured",
      enabled: configured("OPENAI_API_KEY"),
      models: routerModels("openai"),
      note: "WHITE HACKER fallback provider. Readiness reflects server-side credential presence; a live call verifies the key.",
    },
    {
      id: "anthropic",
      label: "Anthropic",
      kind: "cloud",
      readiness: configured("ANTHROPIC_API_KEY") ? "ready" : "not_configured",
      enabled: configured("ANTHROPIC_API_KEY"),
      models: routerModels("anthropic"),
      note: "WHITE HACKER fallback provider; readiness reflects credential presence only.",
    },
    {
      id: "gemini",
      label: "Gemini",
      kind: "cloud",
      readiness: configured("GEMINI_API_KEY") ? "ready" : "not_configured",
      enabled: configured("GEMINI_API_KEY"),
      models: routerModels("gemini"),
      note: "WHITE HACKER fallback provider; readiness reflects credential presence only.",
    },
    {
      id: "cerebras",
      label: "Cerebras",
      kind: "cloud",
      readiness: configured("CEREBRAS_API_KEY") ? "shadowcore_managed" : "not_configured",
      enabled: false,
      models: [],
      note: "Supported by SHADOWCORE BRAIN, not by the WHITE HACKER fallback router. Enable it in SHADOWCORE.",
    },
    {
      id: "ollama",
      label: "Local Llama (Ollama)",
      kind: "local",
      readiness: ollama.available ? "ready" : "unreachable",
      enabled: ollama.available,
      models: routerModels("ollama"),
      note: ollama.available ? "Loopback Ollama endpoint responded." : ollama.reason ?? "Loopback Ollama endpoint is unavailable.",
    },
    {
      id: "groq",
      label: "Groq",
      kind: "cloud",
      readiness: "not_integrated",
      enabled: false,
      models: [],
      note: "On the integration roadmap. No router adapter exists yet, so it is reported as not integrated.",
    },
    {
      id: "openrouter",
      label: "OpenRouter",
      kind: "cloud",
      readiness: "not_integrated",
      enabled: false,
      models: [],
      note: "On the integration roadmap. No router adapter exists yet, so it is reported as not integrated.",
    },
  ]

  return json({
    shadowcoreState: shadowcore.state,
    providers,
    spendControls: "Spending limits are not exposed to WHITE HACKER; SHADOWCORE manages provider budgets server-side.",
    checkedAt: new Date().toISOString(),
  })
}
