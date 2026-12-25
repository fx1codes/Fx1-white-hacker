"use client"

import useSWR from "swr"
import { Network } from "lucide-react"
import { swrFetcher } from "@/lib/client-api"
import { EmptyState, KeyValue, Notice, Panel, StatusBadge, secondaryButtonClass } from "@/components/ui/primitives"

type EngineStatus = { status?: string; version?: string; detail?: string }
type CoreStatus = { state?: string; service?: string; message?: string }

export function NetworkIntelligence() {
  const engine = useSWR<EngineStatus>("/api/engine/status", swrFetcher, { refreshInterval: 60_000 })
  const core = useSWR<CoreStatus>("/api/core/status", swrFetcher, { refreshInterval: 60_000 })

  const engineReady = Boolean(engine.data?.status === "ready")
  const coreConnected = core.data?.state === "connected"

  return (
    <div className="flex flex-col gap-5">
      <Notice tone="accent">
        Network intelligence needs a vantage point on the network you are authorised to assess. This workstation ships no scanner of its own: it reports the health of the local Python engine and the authenticated FX1 Core Bridge, and stays honest when neither is configured.
      </Notice>

      <div className="grid gap-5 lg:grid-cols-2">
        <Panel
          title="Local Python engine"
          description="Authenticated loopback engine used for local analysis jobs."
          actions={<button type="button" onClick={() => void engine.mutate()} className={secondaryButtonClass}>Recheck</button>}
        >
          <div className="flex items-center justify-between gap-3">
            <span className="flex items-center gap-2 text-sm text-foreground"><Network className="size-4 text-accent" aria-hidden="true" /> Engine health</span>
            <StatusBadge tone={engineReady ? "ok" : engine.error ? "warn" : "neutral"}>{engineReady ? "Ready" : engine.isLoading ? "Checking" : "Unavailable"}</StatusBadge>
          </div>
          <dl className="mt-4 grid gap-3 sm:grid-cols-2">
            <KeyValue label="Version">{engine.data?.version ?? "—"}</KeyValue>
            <KeyValue label="Detail">{engine.data?.detail ?? (engine.error instanceof Error ? engine.error.message : "—")}</KeyValue>
          </dl>
          <p className="mt-4 text-[11px] leading-5 text-muted">
            Requires FX1_LOCAL_API_TOKEN on the server and the engine listening on loopback port 8765. Start it locally with the engine:dev script; it is not hosted on Vercel.
          </p>
        </Panel>

        <Panel
          title="FX1 Core Bridge"
          description="Second loopback service exposed through an authenticated status check."
          actions={<button type="button" onClick={() => void core.mutate()} className={secondaryButtonClass}>Recheck</button>}
        >
          <div className="flex items-center justify-between gap-3">
            <span className="text-sm text-foreground">Bridge state</span>
            <StatusBadge tone={coreConnected ? "ok" : "warn"}>{coreConnected ? "Connected" : core.isLoading ? "Checking" : "Disconnected"}</StatusBadge>
          </div>
          <dl className="mt-4 grid gap-3 sm:grid-cols-2">
            <KeyValue label="Service">{core.data?.service ?? "—"}</KeyValue>
            <KeyValue label="Message">{core.data?.message ?? (core.error instanceof Error ? core.error.message : "—")}</KeyValue>
          </dl>
          <p className="mt-4 text-[11px] leading-5 text-muted">
            Requires FX1_CORE_ENGINE_URL (loopback only) and FX1_CORE_TOKEN. Status refreshes every 60 seconds.
          </p>
        </Panel>
      </div>

      <Panel title="Network inventory" description="Hosts, open services and topology discovered on authorised networks.">
        <EmptyState title="No network inventory source connected">
          Discovery jobs must run from a host that can see the target network. Run the local engine or a future device companion agent inside an authorised scope; results will be attached to evidence with an audit record. Nothing is estimated in the meantime.
        </EmptyState>
      </Panel>
    </div>
  )
}
