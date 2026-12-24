"use client"

import useSWR from "swr"
import { Activity, ShieldAlert } from "lucide-react"
import { swrFetcher } from "@/lib/client-api"
import { Panel, StatusBadge, formatDate, type Tone } from "@/components/ui/primitives"

type AuditPayload = {
  events: Array<{ id: number; createdAt: string; actor: string; category: string; action: string; outcome: string }>
  authEvents: Array<{ id: number; createdAt: string; action: string; outcome: string }>
}

function tone(outcome: string): Tone {
  if (["rejected", "rate_limited", "denied", "revoked"].includes(outcome)) return "danger"
  if (["success", "paired", "owner_local_approval"].includes(outcome)) return "ok"
  return "warn"
}

export function SentinelMonitor() {
  const { data, isLoading, mutate } = useSWR<AuditPayload>("/api/audit?limit=100", swrFetcher, { refreshInterval: 30_000 })

  const securitySignals = [
    ...(data?.authEvents ?? []).filter((event) => ["rejected", "rate_limited"].includes(event.outcome)).map((event) => ({
      id: `auth-${event.id}`, createdAt: event.createdAt, source: "Owner sign-in", summary: `${event.action} ${event.outcome}`, outcome: event.outcome,
    })),
    ...(data?.events ?? []).filter((event) => event.category === "device" || event.outcome === "revoked" || event.outcome === "authentication_failed").map((event) => ({
      id: `audit-${event.id}`, createdAt: event.createdAt, source: `Workstation · ${event.category}`, summary: event.action, outcome: event.outcome,
    })),
  ].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).slice(0, 25)

  return (
    <div className="flex flex-col gap-5">
      <div className="rounded-2xl border border-warn/30 bg-warn/[0.06] p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-xl border border-warn/30 bg-warn/10 text-warn">
              <Activity className="size-5" aria-hidden="true" />
            </span>
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-warn">SENTINEL monitoring</p>
              <h2 className="mt-1 text-lg font-semibold text-foreground">Feed not connected</h2>
            </div>
          </div>
          <StatusBadge tone="warn">No signed feed</StatusBadge>
        </div>
        <p className="mt-4 max-w-3xl text-xs leading-5 text-muted">
          SENTINEL is SHADOWCORE&apos;s continuous defensive monitor. It remains non-blocking and HEART keeps final authorisation authority. SHADOWCORE does not expose a SENTINEL alert or telemetry endpoint to the signed white-hacker service identity, so WHITE HACKER cannot display live alerts and does not simulate any. Alert ingestion is a documented follow-up once SHADOWCORE publishes a signed endpoint.
        </p>
      </div>

      <Panel
        title="Local security signals"
        description="Real events this workstation recorded itself: rejected sign-in attempts, device lifecycle changes and revocations."
        actions={<button type="button" onClick={() => void mutate()} className="text-xs text-accent hover:text-accent-strong">Refresh</button>}
      >
        {isLoading ? <p className="text-sm text-muted">Loading local signals…</p> : null}
        {!isLoading && securitySignals.length === 0 ? (
          <p className="text-xs leading-5 text-muted">No security-relevant events recorded yet. Rejected sign-ins, device revocations and authorisation decisions will appear here.</p>
        ) : null}
        <ul className="flex flex-col gap-2">
          {securitySignals.map((signal) => (
            <li key={signal.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface-raised/50 px-3 py-2 text-xs">
              <span className="flex min-w-0 items-center gap-2">
                <ShieldAlert className="size-3.5 shrink-0 text-warn" aria-hidden="true" />
                <span className="truncate text-foreground">{signal.summary.replace(/_/g, " ")}</span>
                <span className="hidden text-[10px] text-muted sm:inline">· {signal.source}</span>
              </span>
              <span className="flex items-center gap-2">
                <StatusBadge tone={tone(signal.outcome)}>{signal.outcome.replace(/_/g, " ")}</StatusBadge>
                <span className="font-mono text-[10px] text-muted">{formatDate(signal.createdAt)}</span>
              </span>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  )
}
