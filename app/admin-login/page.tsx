"use client"

import { useEffect, useState, type FormEvent } from "react"
import { useRouter } from "next/navigation"
import { ShieldCheck } from "lucide-react"

type Phase = "checking" | "form" | "restoring"

function nextDestination(): string {
  if (typeof window === "undefined") return "/"
  const next = new URLSearchParams(window.location.search).get("next")
  return next && next.startsWith("/") && !next.startsWith("//") ? next : "/"
}

export default function AdminLoginPage() {
  const router = useRouter()
  const [phase, setPhase] = useState<Phase>("checking")
  const [email, setEmail] = useState("fx1faucet@gmail.com")
  const [password, setPassword] = useState("")
  const [rememberDevice, setRememberDevice] = useState(true)
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let active = true
    const destination = nextDestination()

    const check = async () => {
      try {
        const response = await fetch("/api/admin/session", { cache: "no-store", credentials: "same-origin" })
        const session = (await response.json().catch(() => ({}))) as { authenticated?: boolean }
        if (session.authenticated) {
          router.replace(destination)
          return
        }
      } catch {
        // Fall through to renewal attempt.
      }
      if (!active) return
      setPhase("restoring")
      try {
        const renewal = await fetch("/api/admin/session/renew", {
          method: "POST",
          headers: { Origin: window.location.origin },
          cache: "no-store",
          credentials: "same-origin",
        })
        const result = (await renewal.json().catch(() => ({}))) as { authenticated?: boolean }
        if (active && renewal.ok && result.authenticated) {
          router.replace(destination)
          return
        }
      } catch {
        // Renewal is optional; the sign-in form remains available.
      }
      if (active) setPhase("form")
    }

    void check()
    return () => { active = false }
  }, [router])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError("")
    setBusy(true)
    try {
      const response = await fetch("/api/admin/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, rememberDevice }),
        cache: "no-store",
      })
      const result: unknown = await response.json()
      if (!response.ok) {
        setError(typeof result === "object" && result !== null && "error" in result && typeof result.error === "string"
          ? result.error
          : "Sign-in failed.")
        return
      }
      router.replace(nextDestination())
    } catch {
      setError("Unable to reach the sign-in service.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-background px-5 py-10 text-foreground">
      <section className="w-full max-w-md rounded-3xl border border-line bg-surface p-7 shadow-[0_30px_90px_rgba(0,4,20,0.65)]">
        <div className="flex items-center gap-3">
          <span className="flex size-10 items-center justify-center rounded-xl border border-accent/30 bg-accent/10 text-accent">
            <ShieldCheck className="size-5" aria-hidden="true" />
          </span>
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.24em] text-accent">FX1 WHITE HACKER</p>
            <p className="text-[10px] uppercase tracking-[0.18em] text-muted">Owner access · powered by SHADOWCORE</p>
          </div>
        </div>

        <h1 className="mt-6 text-2xl font-semibold tracking-tight text-foreground">Administrator sign in</h1>
        <p className="mt-2 text-sm leading-6 text-muted">
          WHITE HACKER is the sole human owner entry point. Owner identity persists on the server; browser sessions stay signed in until you sign out or revoke them.
        </p>

        {phase === "checking" || phase === "restoring" ? (
          <div role="status" aria-live="polite" className="mt-8 rounded-2xl border border-line bg-surface-raised p-4 text-sm text-muted">
            {phase === "checking" ? "Checking your existing session…" : "No active session. Trying this remembered device…"}
          </div>
        ) : null}

        {phase === "form" ? (
          <form onSubmit={submit} className="mt-7 flex flex-col gap-4">
            <label className="flex flex-col gap-2 text-xs font-medium text-muted">
              Administrator email
              <input
                type="email"
                required
                maxLength={254}
                autoComplete="username"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                className="w-full rounded-xl border border-line bg-background px-4 py-3 text-sm text-foreground outline-none transition focus:border-accent"
              />
            </label>
            <label className="flex flex-col gap-2 text-xs font-medium text-muted">
              Administrator password
              <input
                type="password"
                required
                maxLength={256}
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                className="w-full rounded-xl border border-line bg-background px-4 py-3 text-sm text-foreground outline-none transition focus:border-accent"
              />
            </label>
            <label className="flex items-start gap-3 rounded-xl border border-line bg-surface-raised p-3 text-xs leading-5 text-muted">
              <input
                type="checkbox"
                checked={rememberDevice}
                onChange={(event) => setRememberDevice(event.target.checked)}
                className="mt-0.5 size-4 accent-[var(--accent)]"
              />
              <span>
                <span className="block font-medium text-foreground">Remember this device for 30 days</span>
                Lets this browser renew an expired session automatically. Signing out or revoking the device in Administration cancels it.
              </span>
            </label>
            {error ? (
              <p role="alert" className="rounded-xl border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">{error}</p>
            ) : null}
            <button
              type="submit"
              disabled={busy}
              className="mt-1 min-h-11 rounded-xl bg-accent px-4 py-3 text-sm font-semibold text-background transition hover:bg-accent-strong disabled:cursor-wait disabled:opacity-60"
            >
              {busy ? "Signing in…" : "Sign in securely"}
            </button>
          </form>
        ) : null}

        <p className="mt-6 text-xs leading-5 text-muted">
          Credentials are verified server-side with scrypt. Sessions are signed, HTTP-only, revocable, and roll forward on every visit so they stay active until you sign out.
        </p>
      </section>
    </main>
  )
}
