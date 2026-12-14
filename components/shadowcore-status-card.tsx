import {
  shadowcoreStatusCopy,
  type ShadowcoreDashboardStatus,
  type ShadowcoreDashboardState,
} from "@/lib/shadowcore-dashboard"

const stateStyles: Record<ShadowcoreDashboardState, string> = {
  loading: "border-sky-300/20 bg-sky-300/[0.06] text-sky-200",
  not_configured: "border-slate-300/20 bg-slate-300/[0.05] text-slate-300",
  authentication_failed: "border-rose-300/20 bg-rose-300/[0.06] text-rose-200",
  service_unavailable: "border-amber-300/20 bg-amber-300/[0.06] text-amber-200",
  verified: "border-emerald-300/20 bg-emerald-300/[0.07] text-emerald-200",
  stale: "border-amber-300/20 bg-amber-300/[0.06] text-amber-200",
  error: "border-rose-300/20 bg-rose-300/[0.06] text-rose-200",
}

function formatCheckedAt(value: string | undefined): string | null {
  if (!value) return null
  const timestamp = Date.parse(value)
  return Number.isFinite(timestamp) ? new Date(timestamp).toLocaleString() : null
}

export function ShadowcoreStatusCard({ status }: { status: ShadowcoreDashboardStatus }) {
  const copy = shadowcoreStatusCopy[status.state]
  const checkedAt = formatCheckedAt(status.checkedAt)

  return (
    <section
      aria-label="SHADOWCORE service status"
      aria-live="polite"
      className="mt-3 shrink-0 rounded-2xl border border-[var(--fx-line)] bg-[var(--fx-surface)] p-3.5"
      data-state={status.state}
    >
      <div className="flex items-start justify-between gap-2">
        <div>
          <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">SHADOWCORE</p>
          <p className="mt-1 text-[11px] text-slate-400">Authenticated service status</p>
        </div>
        <span className={`rounded-full border px-2 py-1 text-[9px] font-semibold uppercase tracking-[0.1em] ${stateStyles[status.state]}`}>
          {copy.label}
        </span>
      </div>
      <p className="mt-3 text-[10px] leading-4 text-slate-400">{copy.detail}</p>
      {checkedAt && status.checkedAt && (
        <p className="mt-2 border-t border-[var(--fx-line)] pt-2 text-[9px] text-slate-500">
          Last status timestamp: <time dateTime={status.checkedAt}>{checkedAt}</time>
        </p>
      )}
      <p className="mt-2 text-[9px] leading-4 text-slate-600">Service status only; this does not report subsystem health.</p>
    </section>
  )
}
