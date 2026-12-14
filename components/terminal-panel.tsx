"use client"

import { useEffect, useRef, useState } from "react"
import { ChevronDown, ChevronUp, Maximize2, Minimize2, Terminal } from "lucide-react"

export type TerminalOutputEntry = {
  id: string
  timestamp: string
  stream: "system" | "stdout" | "stderr"
  severity: "info" | "warning" | "error"
  text: string
}

type TerminalPanelProps = {
  entries: TerminalOutputEntry[]
  connectionState: "pending" | "connected" | "disconnected"
}

const connectionLabels = {
  pending: "Integration pending",
  connected: "Event stream connected",
  disconnected: "Event stream disconnected",
} as const

const severityStyles = {
  info: "text-slate-300",
  warning: "text-amber-300",
  error: "text-rose-300",
} as const

export function TerminalPanel({ entries, connectionState }: TerminalPanelProps) {
  const [expanded, setExpanded] = useState(false)
  const [presentationMode, setPresentationMode] = useState(false)
  const panelRef = useRef<HTMLElement>(null)
  const priorFocusRef = useRef<HTMLElement | null>(null)

  useEffect(() => {
    if (!presentationMode) return

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setPresentationMode(false)
        return
      }
      if (event.key !== "Tab") return

      const focusable = Array.from(
        panelRef.current?.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], [tabindex]:not([tabindex="-1"])',
        ) ?? [],
      ).filter((element) => !element.hasAttribute("hidden"))
      if (focusable.length === 0) {
        event.preventDefault()
        panelRef.current?.focus()
        return
      }
      const first = focusable[0]
      const last = focusable[focusable.length - 1]
      if (event.shiftKey && (document.activeElement === first || document.activeElement === panelRef.current)) {
        event.preventDefault()
        last.focus()
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault()
        first.focus()
      }
    }

    window.addEventListener("keydown", handleKeyDown)
    return () => window.removeEventListener("keydown", handleKeyDown)
  }, [presentationMode])

  useEffect(() => {
    if (presentationMode) {
      priorFocusRef.current = document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null
      panelRef.current?.focus()
    } else if (priorFocusRef.current) {
      priorFocusRef.current.focus()
      priorFocusRef.current = null
    }
  }, [presentationMode])

  const panelClass = presentationMode
    ? "fixed inset-0 z-[60] h-dvh w-screen rounded-none border-0 shadow-2xl"
    : "shrink-0 border-t border-[var(--fx-line)]"

  return (
    <section
      ref={panelRef}
      tabIndex={-1}
      role={presentationMode ? "dialog" : undefined}
      aria-modal={presentationMode ? true : undefined}
      aria-label={`Terminal output. ${connectionLabels[connectionState]}.`}
      className={`flex min-h-0 flex-col overflow-hidden bg-[var(--fx-surface)] ${panelClass}`}
    >
      <header className="flex min-h-14 items-center gap-3 px-4 sm:px-6">
        <div className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-[var(--fx-line)] bg-white/[0.03] text-[var(--fx-accent)]">
          <Terminal className="size-4" aria-hidden="true" />
        </div>
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-xs font-semibold tracking-wide text-slate-100">FX1 Terminal</h2>
          <p className="hidden text-[10px] text-slate-500 sm:block">Output-only interface · commands unavailable</p>
        </div>
        <span
          aria-hidden="true"
          className={`hidden items-center gap-2 text-[10px] uppercase tracking-[0.12em] sm:inline-flex ${
            connectionState === "connected" ? "text-emerald-300" : "text-amber-300"
          }`}
          role="status"
        >
          <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />
          {connectionLabels[connectionState]}
        </span>
        <span className="sr-only" role="status">{connectionLabels[connectionState]}</span>
        <button
          type="button"
          aria-expanded={expanded}
          aria-controls={expanded ? "fx1-terminal-output" : undefined}
          aria-label={expanded ? "Collapse terminal output" : "Expand terminal output"}
          onClick={() => setExpanded((value) => !value)}
          className="rounded-lg p-2 text-slate-400 transition hover:bg-white/[0.06] hover:text-white"
        >
          {expanded ? <ChevronDown className="size-4" /> : <ChevronUp className="size-4" />}
        </button>
        <button
          type="button"
          aria-label={presentationMode ? "Exit full-screen presentation" : "Open full-screen presentation"}
          title={presentationMode ? "Exit full-screen presentation (Esc)" : "Full-screen presentation"}
          onClick={() => {
            setExpanded(true)
            setPresentationMode((value) => !value)
          }}
          className="rounded-lg p-2 text-slate-400 transition hover:bg-white/[0.06] hover:text-white"
        >
          {presentationMode ? <Minimize2 className="size-4" /> : <Maximize2 className="size-4" />}
        </button>
      </header>

      {expanded && (
        <div
          id="fx1-terminal-output"
          role="log"
          aria-live="polite"
          aria-relevant="additions text"
          aria-label="Terminal event output"
          tabIndex={0}
          className="min-h-0 flex-1 overflow-y-auto border-t border-[var(--fx-line)] bg-[#070b12] px-4 py-4 font-mono text-xs sm:px-6"
        >
          {entries.length === 0 ? (
            <div className="flex min-h-28 flex-col items-center justify-center gap-2 text-center">
              <p className="text-slate-400">
                {connectionState === "connected"
                  ? "Connected. Waiting for the first event."
                  : connectionState === "disconnected"
                    ? "Event stream disconnected. No new events are available."
                    : "Terminal integration is pending."}
              </p>
              <p className="max-w-lg text-[11px] leading-5 text-slate-600">
                {connectionState === "pending"
                  ? "Authenticated backend command and event-stream integration has not been implemented. No commands are sent from this panel."
                  : "This output-only panel does not send commands."}
              </p>
            </div>
          ) : (
            <ol className="space-y-2">
              {entries.map((entry) => (
                <li key={entry.id} className="grid gap-1 sm:grid-cols-[6.5rem_4rem_4.5rem_minmax(0,1fr)] sm:gap-3">
                  <time className="text-slate-600" dateTime={entry.timestamp}>
                    {new Date(entry.timestamp).toLocaleTimeString()}
                  </time>
                  <span className="uppercase text-slate-500">{entry.stream}</span>
                  <span className={`uppercase ${severityStyles[entry.severity]}`}>{entry.severity}</span>
                  <p className="whitespace-pre-wrap break-words text-slate-300">{entry.text}</p>
                </li>
              ))}
            </ol>
          )}
        </div>
      )}
    </section>
  )
}
