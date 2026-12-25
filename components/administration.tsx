"use client"

import { useState } from "react"
import useSWR from "swr"
import { MonitorSmartphone, ShieldAlert, ShieldCheck, X } from "lucide-react"
import { apiFetch, swrFetcher } from "@/lib/client-api"
import type { FreshAuthPurpose } from "@/lib/owner-fresh-auth-shared"
import { OWNER_REAUTH_HEADER_DISPLAY, useFreshAuthorization } from "@/components/fresh-authorization"
import { ErrorNote, KeyValue, Panel, StatusBadge, formatDate, formatRelative, secondaryButtonClass } from "@/components/ui/primitives"

type SessionInfo = {
  authenticated: boolean
  email?: string
  role?: string
  identityKind?: string
  primaryAdministrator?: boolean
  administrator?: boolean
  sessionReference?: string
  expiresAt?: string
  rememberedDevice?: boolean
}

const SENSITIVE_SESSION_ACTIONS: Record<string, FreshAuthPurpose> = {
  "revoke-session": "session:revoke",
  "revoke-other-sessions": "session:revoke_others",
  "revoke-remembered-device": "session:revoke_remembered_device",
}
type SessionRecord = { reference: string; email: string; deviceId: string | null; createdAt: string; expiresAt: string; lastSeenAt: string; userAgent: string | null }
type RememberedDevice = { id: string; email: string; label: string; createdAt: string; lastUsedAt: string | null; expiresAt: string; revokedAt: string | null; userAgent: string | null; active: boolean }
type AuthEvent = { id: number; createdAt: string; email: string | null; action: string; outcome: string; detail: Record<string, unknown> }
type SessionsPayload = { sessions: SessionRecord[]; rememberedDevices: RememberedDevice[]; authEvents: AuthEvent[]; currentReference: string | null }

export function Administration() {
  const { data: session } = useSWR<SessionInfo>("/api/admin/session", swrFetcher)
  const { data, error, isLoading, mutate } = useSWR<SessionsPayload>("/api/admin/sessions", swrFetcher)
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState("")
  const { requireFreshAuth, dialog } = useFreshAuthorization()

  async function post(action: string, extra: Record<string, unknown> = {}) {
    setActionError("")
    const purpose = SENSITIVE_SESSION_ACTIONS[action]
    let headers: Record<string, string> | undefined
    if (purpose) {
      const grant = await requireFreshAuth(purpose)
      if (!grant) return
      headers = { [OWNER_REAUTH_HEADER_DISPLAY]: grant }
    }
    setBusy(true)
    try {
      const payload = await apiFetch<SessionsPayload>("/api/admin/sessions", { method: "POST", body: JSON.stringify({ action, ...extra }), headers })
      await mutate(payload, { revalidate: false })
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : "Action failed.")
    } finally {
      setBusy(false)
    }
  }

  const currentReference = data?.currentReference ?? null

  return (
    <div className="flex flex-col gap-5">
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Panel title="Owner identity" description="There is exactly one human owner account. Identity lives on the server; browsers only hold revocable session cookies.">
          <dl className="grid gap-4 sm:grid-cols-2">
            <KeyValue label="Owner">{session?.email ?? "…"}</KeyValue>
            <KeyValue label="Role">
              {session?.identityKind === "owner" ? "Owner · Primary administrator (sole human entry point)" : "Administrator (sole human entry point)"}
            </KeyValue>
            <KeyValue label="Session reference"><span className="font-mono text-xs">{session?.sessionReference ?? "—"}</span></KeyValue>
            <KeyValue label="Session expires">{formatDate(session?.expiresAt)}</KeyValue>
            <KeyValue label="Remembered device on this browser">{session?.rememberedDevice ? "Yes" : "No"}</KeyValue>
            <KeyValue label="Fresh authorization">Required for sensitive operations (5-minute password-bound grant)</KeyValue>
          </dl>
          <p className="mt-4 text-[11px] leading-5 text-muted">
            Sessions roll forward instead of expiring: each sign-in lasts a year, and every visit plus the workstation keep-alive extends it by another year once fewer than 30 days remain. A remembered browser can still renew a missing session for 30 days using a rotating, single-use device token stored as a hash. Owner records are never deleted for inactivity. Signing out revokes both the session and the remembered device on that browser.
          </p>
        </Panel>

        <Panel title="Readiness of advanced owner protections">
          <ul className="flex flex-col gap-3 text-xs leading-5">
            <li className="flex items-start gap-3"><ShieldAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden="true" /><span><span className="font-medium text-foreground">MFA: not implemented.</span> <span className="text-muted">No TOTP enrolment or recovery codes exist yet; access relies on the scrypt-hashed password and revocable sessions.</span></span></li>
            <li className="flex items-start gap-3"><ShieldAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden="true" /><span><span className="font-medium text-foreground">Recovery flow: manual only.</span> <span className="text-muted">Recovery uses the hosting platform&apos;s secret store to rotate FX1_ADMIN_PASSWORD_HASH or FX1_SESSION_SECRET; no self-service recovery exists.</span></span></li>
            <li className="flex items-start gap-3"><ShieldAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden="true" /><span><span className="font-medium text-foreground">Owner assertion to SHADOWCORE: issued, HEART enforcement pending.</span> <span className="text-muted">Privileged calls first pass HEART service verification and carry a signed, short-lived, nonce-bound FX1-OWNER-SESSION-V1 assertion for the mapped owner session. Revocations are queued and retried; the current SHADOWCORE branch does not consume these assertions or expose the revocation endpoint yet.</span></span></li>
            <li className="flex items-start gap-3"><ShieldCheck className="mt-0.5 size-4 shrink-0 text-ok" aria-hidden="true" /><span><span className="font-medium text-foreground">Account persistence: durable.</span> <span className="text-muted">Owner sessions, remembered devices and sign-in events are stored in the workstation database, separate from SHADOWCORE.</span></span></li>
          </ul>
        </Panel>
      </div>

      {actionError ? <ErrorNote>{actionError}</ErrorNote> : null}
      {error ? <ErrorNote>Session records unavailable: {error instanceof Error ? error.message : "unknown error"}</ErrorNote> : null}

      <Panel
        title="Active owner sessions"
        description="Revoke any session you do not recognise. The current session must be ended with Sign out."
        actions={
          <button type="button" disabled={busy || !data} onClick={() => void post("revoke-other-sessions")} className={secondaryButtonClass}>
            Revoke all other sessions
          </button>
        }
      >
        {isLoading ? <p className="text-sm text-muted">Loading sessions…</p> : null}
        {(data?.sessions.length ?? 0) === 0 && !isLoading ? <p className="text-xs text-muted">No active sessions found.</p> : null}
        <ul className="flex flex-col gap-2">
          {data?.sessions.map((item) => (
            <li key={item.reference} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface-raised/50 px-3 py-2.5 text-xs">
              <div className="min-w-0">
                <p className="flex items-center gap-2 font-medium text-foreground">
                  {item.userAgent ?? "Unknown browser"}
                  {item.reference === currentReference ? <StatusBadge tone="accent">This session</StatusBadge> : null}
                </p>
                <p className="mt-1 font-mono text-[10px] text-muted">
                  {item.reference} · created {formatRelative(item.createdAt)} · expires {formatDate(item.expiresAt)}
                </p>
              </div>
              {item.reference !== currentReference ? (
                <button type="button" disabled={busy} onClick={() => void post("revoke-session", { reference: item.reference })} className={`${secondaryButtonClass} text-danger`}>
                  <X className="size-4" /> Revoke
                </button>
              ) : null}
            </li>
          ))}
        </ul>
      </Panel>

      <Panel title="Remembered devices" description="Browsers allowed to renew the owner session after it expires.">
        {(data?.rememberedDevices.length ?? 0) === 0 && !isLoading ? <p className="text-xs text-muted">No remembered devices. Enable &quot;Remember this device&quot; on the sign-in screen to add one.</p> : null}
        <ul className="flex flex-col gap-2">
          {data?.rememberedDevices.map((device) => {
            const active = device.active
            return (
              <li key={device.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface-raised/50 px-3 py-2.5 text-xs">
                <div className="min-w-0">
                  <p className="flex items-center gap-2 font-medium text-foreground">
                    <MonitorSmartphone className="size-3.5 text-accent" aria-hidden="true" />
                    {device.label}
                    <StatusBadge tone={active ? "ok" : "neutral"}>{active ? "Active" : device.revokedAt ? "Revoked" : "Expired"}</StatusBadge>
                  </p>
                  <p className="mt-1 font-mono text-[10px] text-muted">
                    issued {formatDate(device.createdAt)} · last used {device.lastUsedAt ? formatRelative(device.lastUsedAt) : "never"} · expires {formatDate(device.expiresAt)}
                  </p>
                </div>
                {active ? (
                  <button type="button" disabled={busy} onClick={() => void post("revoke-remembered-device", { id: device.id })} className={`${secondaryButtonClass} text-danger`}>
                    <X className="size-4" /> Forget
                  </button>
                ) : null}
              </li>
            )
          })}
        </ul>
      </Panel>

      <Panel title="Session lifecycle audit" description="Newest sign-in, renewal and revocation events.">
        <div className="fx-scroll overflow-x-auto">
          <table className="w-full min-w-[34rem] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-line text-[10px] uppercase tracking-[0.16em] text-muted">
                <th className="py-2 pr-3 font-semibold">When</th>
                <th className="py-2 pr-3 font-semibold">Action</th>
                <th className="py-2 pr-3 font-semibold">Outcome</th>
                <th className="py-2 font-semibold">Detail</th>
              </tr>
            </thead>
            <tbody>
              {data?.authEvents.map((event) => (
                <tr key={event.id} className="border-b border-line/60 align-top">
                  <td className="py-2 pr-3 font-mono text-[11px] text-muted">{formatDate(event.createdAt)}</td>
                  <td className="py-2 pr-3 text-foreground">{event.action.replace(/_/g, " ")}</td>
                  <td className="py-2 pr-3"><StatusBadge tone={event.outcome === "success" ? "ok" : event.outcome === "rejected" || event.outcome === "rate_limited" ? "danger" : "warn"}>{event.outcome.replace(/_/g, " ")}</StatusBadge></td>
                  <td className="py-2 font-mono text-[10px] text-muted">{JSON.stringify(event.detail)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {(data?.authEvents.length ?? 0) === 0 && !isLoading ? <p className="mt-3 text-xs text-muted">No sign-in events recorded yet.</p> : null}
      </Panel>

      {dialog}
    </div>
  )
}
