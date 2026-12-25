"use client"

import { useState } from "react"
import useSWR from "swr"
import { RefreshCw } from "lucide-react"
import { swrFetcher } from "@/lib/client-api"
import { EmptyState, ErrorNote, Panel, StatusBadge, formatDate, secondaryButtonClass, type Tone } from "@/components/ui/primitives"

type AuditEvent = { id: number; createdAt: string; actor: string; category: string; action: string; target: string | null; outcome: string; detail: Record<string, unknown> }
type AuthEvent = { id: number; createdAt: string; email: string | null; action: string; outcome: string; detail: Record<string, unknown> }
type AuditPayload = { events: AuditEvent[]; authEvents: AuthEvent[] }

function outcomeTone(outcome: string): Tone {
  if (["success", "paired", "owner_local_approval", "verified", "authorized"].includes(outcome)) return "ok"
  if (["rejected", "rate_limited", "denied", "revoked"].includes(outcome)) return "danger"
  if (["awaiting_pairing", "stale"].includes(outcome)) return "warn"
  return "neutral"
}

export function ActivityAudit() {
  const { data, error, isLoading, isValidating, mutate } = useSWR<AuditPayload>("/api/audit?limit=150", swrFetcher)
  const [category, setCategory] = useState("all")

  const events = data?.events ?? []
  const categories = ["all", ...Array.from(new Set(events.map((event) => event.category)))]
  const filtered = category === "all" ? events : events.filter((event) => event.category === category)

  return (
    <div className="flex flex-col gap-5">
      <NoticeLine />
      {error ? <ErrorNote>Audit history unavailable: {error instanceof Error ? error.message : "unknown error"}</ErrorNote> : null}

      <Panel
        title="Workstation audit trail"
        description="Server-recorded actions from device enrolment, SHADOWCORE diagnostics and session administration."
        actions={
          <button type="button" onClick={() => void mutate()} disabled={isValidating} className={secondaryButtonClass}>
            <RefreshCw className={`size-4 ${isValidating ? "animate-spin" : ""}`} /> Refresh
          </button>
        }
      >
        <div className="mb-4 flex flex-wrap gap-1.5" role="group" aria-label="Filter audit events by category">
          {categories.map((item) => (
            <button
              key={item}
              type="button"
              onClick={() => setCategory(item)}
              aria-pressed={category === item}
              className={`rounded-lg border px-3 py-1.5 text-[11px] font-medium transition ${
                category === item ? "border-accent/50 bg-accent/10 text-accent-strong" : "border-line text-muted hover:text-foreground"
              }`}
            >
              {item}
            </button>
          ))}
        </div>

        {isLoading ? <p className="text-sm text-muted">Loading audit history…</p> : null}
        {!isLoading && filtered.length === 0 ? (
          <EmptyState title="No audit records in this view">
            Actions you take in the workstation — registering a device, running a SHADOWCORE probe, authorising or revoking a device — are written here.
          </EmptyState>
        ) : null}

        {filtered.length > 0 ? (
          <div className="fx-scroll overflow-x-auto">
            <table className="w-full min-w-[46rem] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-line text-[10px] uppercase tracking-[0.16em] text-muted">
                  <th className="py-2 pr-3 font-semibold">When</th>
                  <th className="py-2 pr-3 font-semibold">Category</th>
                  <th className="py-2 pr-3 font-semibold">Action</th>
                  <th className="py-2 pr-3 font-semibold">Target</th>
                  <th className="py-2 pr-3 font-semibold">Outcome</th>
                  <th className="py-2 font-semibold">Detail</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((event) => (
                  <tr key={event.id} className="border-b border-line/60 align-top">
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-muted">{formatDate(event.createdAt)}</td>
                    <td className="py-2.5 pr-3 text-accent-strong">{event.category}</td>
                    <td className="py-2.5 pr-3 text-foreground">{event.action.replace(/_/g, " ")}</td>
                    <td className="py-2.5 pr-3 font-mono text-[10px] text-muted">{event.target ? (event.target.length > 20 ? event.target.slice(0, 8) + "…" : event.target) : "—"}</td>
                    <td className="py-2.5 pr-3"><StatusBadge tone={outcomeTone(event.outcome)}>{event.outcome.replace(/_/g, " ")}</StatusBadge></td>
                    <td className="py-2.5 font-mono text-[10px] text-muted">{JSON.stringify(event.detail)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Panel>

      <Panel title="Owner sign-in events" description="Login, renewal and revocation history for the administrator account.">
        {(data?.authEvents.length ?? 0) === 0 && !isLoading ? <p className="text-xs text-muted">No sign-in events recorded yet.</p> : null}
        <ul className="flex flex-col gap-2">
          {data?.authEvents.map((event) => (
            <li key={event.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface-raised/50 px-3 py-2 text-xs">
              <span className="text-foreground">{event.action.replace(/_/g, " ")}</span>
              <span className="flex items-center gap-2">
                <StatusBadge tone={outcomeTone(event.outcome)}>{event.outcome.replace(/_/g, " ")}</StatusBadge>
                <span className="font-mono text-[10px] text-muted">{formatDate(event.createdAt)}</span>
              </span>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  )
}

function NoticeLine() {
  return (
    <div className="rounded-xl border border-line bg-surface-raised/60 px-4 py-3 text-xs leading-5 text-muted">
      Audit entries are written by WHITE HACKER&apos;s server to its own database. Browser-local records inside the assessment workspace stay browser-local and are not presented as tamper-resistant evidence. Owner sign-in events are stored in a separate table with the same retention.
    </div>
  )
}
