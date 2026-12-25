"use client"

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react"
import { ShieldCheck, X } from "lucide-react"
import { apiFetch } from "@/lib/client-api"
import {
  OWNER_REAUTH_HEADER_DISPLAY,
  OWNER_FRESH_AUTH_PURPOSES,
  type FreshAuthPurpose,
} from "@/lib/owner-fresh-auth-shared"
import { ErrorNote, inputClass, primaryButtonClass, secondaryButtonClass } from "@/components/ui/primitives"

type CachedGrant = { token: string; expiresAt: number }
type PendingRequest = { purpose: FreshAuthPurpose; resolve: (grant: string | null) => void }

export { OWNER_REAUTH_HEADER_DISPLAY }

/**
 * Step-up owner authorization for sensitive operations.
 *
 * `requireFreshAuth(purpose)` resolves to a short-lived grant after the owner
 * re-enters the owner password in the dialog, or `null` when cancelled. Grants
 * are cached per purpose for their 5-minute lifetime and bound server-side to
 * this session and operation.
 */
export function useFreshAuthorization() {
  const grantsRef = useRef<Map<FreshAuthPurpose, CachedGrant>>(new Map())
  const pendingRef = useRef<PendingRequest | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const [pending, setPending] = useState<PendingRequest | null>(null)
  const [password, setPassword] = useState("")
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!pending) return
    const frame = window.requestAnimationFrame(() => inputRef.current?.focus())
    return () => window.cancelAnimationFrame(frame)
  }, [pending])

  const requireFreshAuth = useCallback((purpose: FreshAuthPurpose): Promise<string | null> => {
    const cached = grantsRef.current.get(purpose)
    if (cached && cached.expiresAt - 30_000 > Date.now()) return Promise.resolve(cached.token)
    return new Promise<string | null>((resolve) => {
      pendingRef.current?.resolve(null)
      const request: PendingRequest = { purpose, resolve }
      pendingRef.current = request
      setPending(request)
      setPassword("")
      setError("")
    })
  }, [])

  const finish = useCallback((grant: string | null) => {
    const current = pendingRef.current
    pendingRef.current = null
    setPending(null)
    setPassword("")
    current?.resolve(grant)
  }, [])

  const close = useCallback(() => {
    if (busy) return
    setError("")
    finish(null)
  }, [busy, finish])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!pending || busy) return
    setBusy(true)
    setError("")
    try {
      const result = await apiFetch<{ grant: string; expiresAt: string }>("/api/admin/reauth", {
        method: "POST",
        body: JSON.stringify({ purpose: pending.purpose, password }),
      })
      grantsRef.current.set(pending.purpose, { token: result.grant, expiresAt: Date.parse(result.expiresAt) })
      const resolve = pending.resolve
      pendingRef.current = null
      setPending(null)
      setPassword("")
      resolve(result.grant)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Owner verification failed.")
    } finally {
      setBusy(false)
    }
  }

  const meta = pending ? OWNER_FRESH_AUTH_PURPOSES[pending.purpose] : null

  const dialog = pending ? (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-background/80 p-4 backdrop-blur-sm">
      <button type="button" aria-label="Cancel fresh owner authorization" className="absolute inset-0 cursor-default" onClick={close} tabIndex={-1} />
      <form
        onSubmit={(event) => void submit(event)}
        role="dialog"
        aria-modal="true"
        aria-labelledby="fresh-auth-title"
        onKeyDown={(event) => {
          if (event.key === "Escape") close()
        }}
        className="relative z-10 w-full max-w-md rounded-2xl border border-line bg-surface p-5 shadow-2xl"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <span className="flex size-9 shrink-0 items-center justify-center rounded-xl border border-accent/30 bg-accent/10 text-accent">
              <ShieldCheck className="size-4" aria-hidden="true" />
            </span>
            <div>
              <h2 id="fresh-auth-title" className="text-sm font-semibold text-foreground">Fresh owner authorization</h2>
              <p className="mt-1 text-xs leading-5 text-muted">{meta?.label} is a sensitive owner operation.</p>
            </div>
          </div>
          <button type="button" onClick={close} aria-label="Close" className="rounded-lg p-1.5 text-muted transition hover:bg-accent/10 hover:text-foreground">
            <X className="size-4" />
          </button>
        </div>
        <p className="mt-3 text-xs leading-5 text-muted">{meta?.description}</p>
        <p className="mt-2 text-[11px] leading-5 text-muted">
          Re-enter the owner password. The grant lasts 5 minutes and only authorizes this operation on this session.
        </p>
        <label htmlFor="fresh-auth-password" className="mt-4 block text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">
          Owner password
        </label>
        <input
          ref={inputRef}
          id="fresh-auth-password"
          type="password"
          autoComplete="current-password"
          required
          maxLength={256}
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          className={`${inputClass} mt-1.5`}
        />
        {error ? <div className="mt-3"><ErrorNote>{error}</ErrorNote></div> : null}
        <div className="mt-4 flex flex-wrap justify-end gap-2">
          <button type="button" disabled={busy} onClick={close} className={secondaryButtonClass}>Cancel</button>
          <button type="submit" disabled={busy || password.length === 0} className={primaryButtonClass}>
            {busy ? "Verifying…" : "Confirm and continue"}
          </button>
        </div>
      </form>
    </div>
  ) : null

  return { requireFreshAuth, dialog }
}
