"use client"

import useSWR from "swr"
import { RefreshCw } from "lucide-react"
import { swrFetcher } from "@/lib/client-api"
import { ErrorNote, Notice, Panel, StatusBadge, formatDate, secondaryButtonClass, type Tone } from "@/components/ui/primitives"

type ProviderView = {
  id: string
  label: string
  kind: "shadowcore" | "cloud" | "local"
  readiness: "ready" | "not_configured" | "unreachable" | "not_integrated" | "shadowcore_managed"
  enabled: boolean
  models: string[]
  note: string
}

type ProvidersPayload = {
  shadowcoreState: string
  providers: ProviderView[]
  spendControls: string
  checkedAt: string
}

const readinessMeta: Record<ProviderView["readiness"], { label: string; tone: Tone }> = {
  ready: { label: "Ready", tone: "ok" },
  not_configured: { label: "Not configured", tone: "neutral" },
  unreachable: { label: "Unreachable", tone: "warn" },
  not_integrated: { label: "Not integrated", tone: "neutral" },
  shadowcore_managed: { label: "Managed by SHADOWCORE", tone: "accent" },
}

export function ProviderModels() {
  const { data, error, isLoading, isValidating, mutate } = useSWR<ProvidersPayload>("/api/providers", swrFetcher, { refreshInterval: 60_000 })

  return (
    <div className="flex flex-col gap-5">
      <Notice tone="accent">
        Provider credentials stay server-side and are never sent to the browser. &quot;Ready&quot; means the credential or loopback endpoint is present; only an actual request proves a key works. Paid inference runs solely when an operator sends a request from the AI workstation.
      </Notice>

      <Panel
        title="Provider and model readiness"
        description="WHITE HACKER fallback providers plus the SHADOWCORE BRAIN connection. SHADOWCORE selects its own upstream model when it answers."
        actions={
          <button type="button" onClick={() => void mutate()} disabled={isValidating} className={secondaryButtonClass}>
            <RefreshCw className={`size-4 ${isValidating ? "animate-spin" : ""}`} /> Refresh
          </button>
        }
      >
        {isLoading ? <p className="text-sm text-muted">Checking provider readiness…</p> : null}
        {error ? <ErrorNote>Provider status unavailable: {error instanceof Error ? error.message : "unknown error"}</ErrorNote> : null}
        {data ? (
          <ul className="flex flex-col gap-3">
            {data.providers.map((provider) => {
              const meta = readinessMeta[provider.readiness]
              return (
                <li key={provider.id} className="rounded-2xl border border-line bg-surface-raised/60 p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-sm font-semibold text-foreground">{provider.label}</p>
                      <p className="mt-0.5 text-[10px] uppercase tracking-[0.16em] text-muted">{provider.kind} · {provider.id}</p>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge tone={meta.tone}>{meta.label}</StatusBadge>
                      <StatusBadge tone={provider.enabled ? "ok" : "neutral"}>{provider.enabled ? "Enabled" : "Disabled"}</StatusBadge>
                    </div>
                  </div>
                  <p className="mt-3 text-xs leading-5 text-muted">{provider.note}</p>
                  {provider.models.length > 0 ? (
                    <div className="mt-3 flex flex-wrap gap-1.5">
                      {provider.models.map((model) => (
                        <span key={model} className="rounded-lg border border-line bg-background px-2 py-1 font-mono text-[10px] text-accent-strong">{model}</span>
                      ))}
                    </div>
                  ) : null}
                </li>
              )
            })}
          </ul>
        ) : null}
        {data ? (
          <div className="mt-4 flex flex-col gap-1 text-[11px] leading-5 text-muted">
            <p>Spending limits: {data.spendControls}</p>
            <p>Checked {formatDate(data.checkedAt)} · SHADOWCORE service state: {data.shadowcoreState.replace(/_/g, " ")}</p>
            <p>Usage counters and per-provider error rates are not exposed to WHITE HACKER and are intentionally not estimated here.</p>
          </div>
        ) : null}
      </Panel>
    </div>
  )
}
