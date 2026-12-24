import type { ReactNode } from "react"

export type Tone = "ok" | "warn" | "danger" | "accent" | "neutral"

const toneClasses: Record<Tone, string> = {
  ok: "border-ok/30 bg-ok/10 text-ok",
  warn: "border-warn/30 bg-warn/10 text-warn",
  danger: "border-danger/30 bg-danger/10 text-danger",
  accent: "border-accent/30 bg-accent/10 text-accent-strong",
  neutral: "border-line bg-surface-raised text-muted",
}

export function StatusBadge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-semibold uppercase tracking-[0.14em] ${toneClasses[tone]}`}>
      <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />
      {children}
    </span>
  )
}

export function Panel({
  title,
  description,
  actions,
  children,
  className = "",
}: {
  title?: string
  description?: string
  actions?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={`rounded-2xl border border-line bg-surface p-5 ${className}`}>
      {title || description || actions ? (
        <header className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            {title ? <h2 className="text-sm font-semibold tracking-tight text-foreground">{title}</h2> : null}
            {description ? <p className="mt-1 max-w-2xl text-xs leading-5 text-muted">{description}</p> : null}
          </div>
          {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
        </header>
      ) : null}
      {children}
    </section>
  )
}

export function StatTile({ label, value, hint, tone = "neutral" }: { label: string; value: ReactNode; hint?: string; tone?: Tone }) {
  return (
    <div className="rounded-2xl border border-line bg-surface p-4">
      <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">{label}</p>
      <p className={`mt-2 font-mono text-2xl font-semibold tracking-tight ${tone === "ok" ? "text-ok" : tone === "warn" ? "text-warn" : tone === "danger" ? "text-danger" : "text-foreground"}`}>
        {value}
      </p>
      {hint ? <p className="mt-1 text-xs leading-5 text-muted">{hint}</p> : null}
    </div>
  )
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-xl border border-dashed border-line bg-surface-raised/40 px-4 py-8 text-center">
      <p className="text-sm font-medium text-foreground">{title}</p>
      {children ? <div className="mx-auto mt-2 max-w-md text-xs leading-5 text-muted">{children}</div> : null}
    </div>
  )
}

export function ErrorNote({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="rounded-xl border border-danger/40 bg-danger/10 px-3 py-2 text-xs leading-5 text-danger">
      {children}
    </p>
  )
}

export function Notice({ children, tone = "neutral" }: { children: ReactNode; tone?: Tone }) {
  const map: Record<Tone, string> = {
    ok: "border-ok/25 bg-ok/[0.06] text-foreground",
    warn: "border-warn/25 bg-warn/[0.06] text-foreground",
    danger: "border-danger/25 bg-danger/[0.06] text-foreground",
    accent: "border-accent/25 bg-accent/[0.06] text-foreground",
    neutral: "border-line bg-surface-raised/60 text-muted",
  }
  return <div className={`rounded-xl border px-4 py-3 text-xs leading-5 ${map[tone]}`}>{children}</div>
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—"
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) ? new Date(parsed).toLocaleString() : "—"
}

export function formatRelative(value: string | null | undefined): string {
  if (!value) return "never"
  const parsed = Date.parse(value)
  if (!Number.isFinite(parsed)) return "unknown"
  const seconds = Math.round((Date.now() - parsed) / 1000)
  if (seconds < 5) return "just now"
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`
  return `${Math.round(seconds / 86400)}d ago`
}

export function KeyValue({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">{label}</dt>
      <dd className="mt-1 break-words text-sm text-foreground">{children}</dd>
    </div>
  )
}

export const inputClass =
  "w-full rounded-xl border border-line bg-background px-3 py-2.5 text-sm text-foreground outline-none transition placeholder:text-muted/70 focus:border-accent"

export const primaryButtonClass =
  "inline-flex min-h-10 items-center justify-center gap-2 rounded-xl bg-accent px-4 py-2 text-sm font-semibold text-background transition hover:bg-accent-strong disabled:cursor-not-allowed disabled:opacity-50"

export const secondaryButtonClass =
  "inline-flex min-h-10 items-center justify-center gap-2 rounded-xl border border-line bg-surface-raised px-4 py-2 text-sm font-medium text-foreground transition hover:border-accent/40 hover:bg-accent/10 disabled:cursor-not-allowed disabled:opacity-50"
