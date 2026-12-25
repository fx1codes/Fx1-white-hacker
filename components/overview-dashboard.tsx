"use client"

import useSWR from "swr"
import { Activity, ArrowUpRight, Bot, Cpu, Database, Eye, Fingerprint, KeyRound, Radio, Shield, TerminalSquare } from "lucide-react"
import { swrFetcher } from "@/lib/client-api"
import { shadowcoreStatusCopy, type ShadowcoreDashboardStatus } from "@/lib/shadowcore-dashboard"
import { ErrorNote, KeyValue, Panel, StatTile, StatusBadge, formatDate, formatRelative, secondaryButtonClass, type Tone } from "@/components/ui/primitives"

type Overview = {
  shadowcore: { state: string; checkedAt?: string; configuration: { origin: boolean; keyId: boolean; privateKey: boolean; originHost: string | null } }
  ownerAuth: { configured: boolean }
  owner: {
    recognized: boolean
    state: string
    email: string | null
    role: string
    administrator: boolean
    primaryAdministrator: boolean
    sessionReference: string | null
    sessionExpiresAt: string | null
    rememberedDevice: boolean
    detail: string
  }
  ecosystem: {
    summary: { targets: number; registered: number; authorized: number; online: number; pendingApproval: number }
    entries: Array<{ targetId: string; label: string; state: string; connection: string; registered: boolean }>
  }
  database: { configured: boolean; operational: boolean }
  engine: { configured: boolean }
  deviceCredential: { configured: boolean }
  devices: { total: number; authorized: number; awaitingPairing: number; online: number }
  conversations: number
  audit: Array<{ id: number; createdAt: string; action: string; category: string; outcome: string }>
  probes: Array<{ id: number; createdAt: string; state: string }>
}

const stateTone: Record<string, Tone> = {
  verified: "ok",
  stale: "warn",
  not_configured: "neutral",
  authentication_failed: "danger",
  service_unavailable: "warn",
  error: "danger",
  loading: "neutral",
}

export function OverviewDashboard({
  status,
  onNavigate,
}: {
  status: ShadowcoreDashboardStatus
  onNavigate: (section: string) => void
}) {
  const { data, error, isLoading, mutate } = useSWR<Overview>("/api/overview", swrFetcher, { refreshInterval: 45_000 })
  const copy = shadowcoreStatusCopy[status.state]
  const verified = status.state === "verified"

  const organs = [
    {
      name: "HEART",
      role: "Trust and authorisation",
      icon: Shield,
      state: verified ? "Verifying service identity" : "Not verified",
      tone: (verified ? "ok" : "warn") as Tone,
      detail: verified ? "The signed WHITE HACKER service identity passed SHADOWCORE validation." : "HEART has not verified this service. Configure the connection in Settings.",
    },
    {
      name: "BRAIN",
      role: "Reasoning and orchestration",
      icon: Bot,
      state: verified && data?.deviceCredential.configured ? "Reachable" : data?.deviceCredential.configured ? "Not verified" : "Device credential missing",
      tone: (verified && data?.deviceCredential.configured ? "ok" : "warn") as Tone,
      detail: verified && data?.deviceCredential.configured
        ? "Signed BRAIN queries are enabled for this deployment."
        : "BRAIN queries need the service connection plus FX1_DEVICE_ID / FX1_DEVICE_TOKEN on this deployment.",
    },
    {
      name: "MIND",
      role: "Governed memory",
      icon: Fingerprint,
      state: "Reported by SHADOWCORE",
      tone: "neutral" as Tone,
      detail: "Learning storage state is reported by the signed learning/status endpoint; open the memory workspace for details.",
    },
    {
      name: "EYES",
      role: "Visual perception",
      icon: Eye,
      state: "Not integrated",
      tone: "neutral" as Tone,
      detail: "No camera authorisation flow or image path is wired to the signed BRAIN contract, which accepts text only.",
    },
    {
      name: "EARS",
      role: "Audio input",
      icon: Radio,
      state: "Browser voice only",
      tone: "neutral" as Tone,
      detail: "Dictation runs in your browser through the Web Speech API. SHADOWCORE has no signed audio endpoint here.",
    },
    {
      name: "MOUTH",
      role: "Text and voice output",
      icon: TerminalSquare,
      state: "Workstation output",
      tone: "neutral" as Tone,
      detail: "Replies render in the AI workstation and can be spoken with your browser's speech synthesis.",
    },
    {
      name: "SENTINEL",
      role: "Continuous monitoring",
      icon: Activity,
      state: "No signed feed",
      tone: "neutral" as Tone,
      detail: "SENTINEL runs inside SHADOWCORE. Its alerts are not exposed to signed service requests yet.",
    },
  ]

  return (
    <div className="flex flex-col gap-5">
      <section className="relative overflow-hidden rounded-3xl border border-line bg-surface px-5 py-7 sm:px-8">
        <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent/70 to-transparent" aria-hidden="true" />
        <div className="flex flex-wrap items-end justify-between gap-6">
          <div className="max-w-2xl">
            <p className="text-[10px] font-semibold uppercase tracking-[0.24em] text-accent">FX1 WHITE HACKER · owner workstation</p>
            <h2 className="mt-3 text-3xl font-semibold leading-tight tracking-[-0.03em] text-foreground sm:text-4xl">
              One operator surface for SHADOWCORE intelligence.
            </h2>
            <p className="mt-3 text-sm leading-6 text-muted">
              WHITE HACKER stays the single human control point. SHADOWCORE remains the intelligence engine, HEART the authorisation authority and MIND the governed memory. Every status below is read from a real check — nothing is simulated.
            </p>
          </div>
          <div className="flex flex-col items-start gap-3">
            <StatusBadge tone={stateTone[status.state] ?? "neutral"}>{copy.label}</StatusBadge>
            <p className="max-w-xs text-xs leading-5 text-muted">{copy.detail}</p>
            <div className="flex gap-2">
              <button type="button" onClick={() => onNavigate("shadowcore")} className={secondaryButtonClass}>
                Open AI workstation <ArrowUpRight className="size-4" />
              </button>
              <button type="button" onClick={() => void mutate()} className={secondaryButtonClass}>Refresh</button>
            </div>
          </div>
        </div>
      </section>

      {error ? <ErrorNote>Overview data is unavailable: {error instanceof Error ? error.message : "unknown error"}</ErrorNote> : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile label="SHADOWCORE service" value={copy.label} tone={stateTone[status.state] ?? "neutral"} hint={data?.shadowcore.configuration.originHost ? `Origin ${data.shadowcore.configuration.originHost}` : "No origin configured"} />
        <StatTile label="Devices authorised" value={data ? `${data.devices.authorized}/${data.devices.total}` : "—"} hint={data ? `${data.devices.awaitingPairing} awaiting pairing · ${data.devices.online} online` : "Loading registry"} />
        <StatTile label="Saved conversations" value={data?.conversations ?? "—"} hint="Owner-scoped AI workstation history" />
        <StatTile label="Owner sign-in" value={isLoading ? "…" : data?.ownerAuth.configured ? "Configured" : "Unavailable"} tone={data?.ownerAuth.configured ? "ok" : "warn"} hint={data?.database.operational ? "Durable store operational" : data?.database.configured ? "Database unreachable" : "No database configured"} />
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
        <Panel
          title="Recognized owner"
          description="Server-derived identity. Browsers only hold a revocable session cookie."
          actions={
            <button type="button" onClick={() => onNavigate("owner")} className="text-xs text-accent hover:text-accent-strong">Owner &amp; device control</button>
          }
        >
          <dl className="grid gap-4 sm:grid-cols-2">
            <KeyValue label="Owner">{data?.owner.email ?? "—"}</KeyValue>
            <KeyValue label="Role">{data?.owner.primaryAdministrator ? "Owner · Primary administrator" : "Not recognized"}</KeyValue>
            <KeyValue label="Authorization state">
              <StatusBadge tone={data?.owner.recognized ? "ok" : "warn"}>{data?.owner.recognized ? "Recognized" : (data?.owner.state ?? "Unknown").replace(/_/g, " ")}</StatusBadge>
            </KeyValue>
            <KeyValue label="Session">
              {data?.owner.sessionReference ? `${data.owner.sessionReference} · ${data.owner.rememberedDevice ? "remembered device" : "session only"}` : "No verified session"}
            </KeyValue>
          </dl>
          {data?.owner.sessionExpiresAt ? (
            <p className="mt-3 text-[11px] leading-5 text-muted">Session expiry {formatDate(data.owner.sessionExpiresAt)}. Sensitive operations require re-entering the owner password.</p>
          ) : null}
        </Panel>

        <Panel title="Device ecosystem" description="Five target devices; readiness comes only from real registered records.">
          {(data?.ecosystem.entries.length ?? 0) === 0 ? (
            <p className="text-xs text-muted">No ecosystem data yet. Register devices in Device management.</p>
          ) : (
            <ul className="grid gap-2 sm:grid-cols-2">
              {data?.ecosystem.entries.map((entry) => {
                const tone: Tone = entry.state === "authorized" ? "ok"
                  : entry.state === "paired" || entry.state === "awaiting_pairing" ? "warn"
                    : entry.state === "revoked" ? "danger" : "neutral"
                return (
                  <li key={entry.targetId} className="flex items-center justify-between gap-2 rounded-xl border border-line bg-surface-raised/50 px-3 py-2 text-xs">
                    <span className="truncate text-foreground">{entry.label}</span>
                    <StatusBadge tone={tone}>{entry.state.replace(/_/g, " ")}</StatusBadge>
                  </li>
                )
              })}
            </ul>
          )}
          {data ? (
            <p className="mt-3 text-[11px] leading-5 text-muted">
              {data.ecosystem.summary.registered} of {data.ecosystem.summary.targets} targets registered · {data.ecosystem.summary.authorized} authorized · {data.ecosystem.summary.pendingApproval} awaiting approval
            </p>
          ) : null}
        </Panel>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <Panel title="Organ topology" description="What each SHADOWCORE organ contributes to this workstation right now.">
          <ol className="relative flex flex-col">
            {organs.map((organ, index) => {
              const Icon = organ.icon
              return (
                <li key={organ.name} className="relative flex gap-4 pb-5 last:pb-0">
                  {index < organs.length - 1 ? <span className="absolute left-[18px] top-10 h-[calc(100%-2.25rem)] w-px bg-line" aria-hidden="true" /> : null}
                  <span className="relative z-10 flex size-9 shrink-0 items-center justify-center rounded-full border border-line bg-surface-raised text-accent">
                    <Icon className="size-4" aria-hidden="true" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="font-mono text-xs font-semibold tracking-[0.18em] text-foreground">{organ.name}</p>
                      <StatusBadge tone={organ.tone}>{organ.state}</StatusBadge>
                    </div>
                    <p className="mt-1 text-xs text-accent-strong">{organ.role}</p>
                    <p className="mt-1 text-xs leading-5 text-muted">{organ.detail}</p>
                  </div>
                </li>
              )
            })}
          </ol>
        </Panel>

        <div className="flex flex-col gap-5">
          <Panel title="Recent activity" description="Newest audit records written by this workstation." actions={
            <button type="button" onClick={() => onNavigate("audit")} className="text-xs text-accent hover:text-accent-strong">View all</button>
          }>
            {isLoading ? <p className="text-sm text-muted">Loading activity…</p> : null}
            {!isLoading && (data?.audit.length ?? 0) === 0 ? <p className="text-xs leading-5 text-muted">No workstation audit records yet. Device, diagnostics and session actions appear here as they happen.</p> : null}
            <ul className="flex flex-col gap-2">
              {data?.audit.map((event) => (
                <li key={event.id} className="flex items-center justify-between gap-3 rounded-xl border border-line bg-surface-raised/50 px-3 py-2 text-xs">
                  <span className="min-w-0 truncate text-foreground">{event.action.replace(/_/g, " ")}</span>
                  <span className="shrink-0 font-mono text-[10px] text-muted">{formatRelative(event.createdAt)}</span>
                </li>
              ))}
            </ul>
          </Panel>

          <Panel title="Deployment readiness">
            <dl className="grid gap-3 text-xs">
              <div className="flex items-center justify-between gap-3"><dt className="inline-flex items-center gap-2 text-muted"><Database className="size-3.5" /> Owner + workstation database</dt><dd><StatusBadge tone={data?.database.operational ? "ok" : data?.database.configured ? "danger" : "warn"}>{data?.database.operational ? "Operational" : data?.database.configured ? "Unreachable" : "Not configured"}</StatusBadge></dd></div>
              <div className="flex items-center justify-between gap-3"><dt className="inline-flex items-center gap-2 text-muted"><KeyRound className="size-3.5" /> FX1 device credential</dt><dd><StatusBadge tone={data?.deviceCredential.configured ? "ok" : "neutral"}>{data?.deviceCredential.configured ? "Configured" : "Not configured"}</StatusBadge></dd></div>
              <div className="flex items-center justify-between gap-3"><dt className="inline-flex items-center gap-2 text-muted"><Cpu className="size-3.5" /> Local engine token</dt><dd><StatusBadge tone={data?.engine.configured ? "ok" : "neutral"}>{data?.engine.configured ? "Configured" : "Not configured"}</StatusBadge></dd></div>
            </dl>
            <p className="mt-4 text-[11px] leading-5 text-muted">
              SHADOWCORE credentials: origin {data?.shadowcore.configuration.origin ? "set" : "missing"}, key ID {data?.shadowcore.configuration.keyId ? "set" : "missing"}, private key {data?.shadowcore.configuration.privateKey ? "set" : "missing"}.
            </p>
          </Panel>

          <Panel title="Diagnostic history" description="Signed SHADOWCORE probes recorded by this deployment.">
            {(data?.probes.length ?? 0) === 0 ? <p className="text-xs text-muted">No probes recorded yet. Run one from Settings → Connection portal.</p> : (
              <ul className="flex flex-col gap-1.5 text-xs">
                {data?.probes.map((probe) => (
                  <li key={probe.id} className="flex items-center justify-between gap-2 rounded-lg border border-line px-3 py-1.5">
                    <span className="font-mono text-[11px] text-muted">{formatDate(probe.createdAt)}</span>
                    <StatusBadge tone={stateTone[probe.state] ?? "neutral"}>{probe.state}</StatusBadge>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      </div>
    </div>
  )
}
