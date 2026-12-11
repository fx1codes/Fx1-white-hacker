"use client"

import { useEffect, useState, type ChangeEvent, type FormEvent } from "react"

type LearningRecord = {
  recordId: string
  kind: "lesson" | "correction" | "observation"
  status: "proposed" | "approved" | "rejected"
  title: string
  content: string
  sourceName: string
  confidence: number
  version: number
  sourceSha256: string
  createdAt: string
}

type Snapshot = {
  records: LearningRecord[]
  devices: Array<{ deviceId: string; label: string; lastSeenAt: string | null; revokedAt: string | null }>
  events: Array<{ eventId: string; action: string; detail: Record<string, unknown>; createdAt: string }>
  metrics: Record<string, number>
}

export function LearningCentre() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null)
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)
  const [title, setTitle] = useState("")
  const [sourceName, setSourceName] = useState("")
  const [content, setContent] = useState("")
  const [confidence, setConfidence] = useState("0.8")
  const [enrollment, setEnrollment] = useState<{ deviceId: string; deviceToken: string } | null>(null)

  async function load() {
    setError("")
    try {
      const response = await fetch("/api/learning", { cache: "no-store" })
      const result = await response.json()
      if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "Unable to load learning data.")
      setSnapshot(result)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Unable to load learning data.")
    }
  }

  useEffect(() => { void load() }, [])

  async function postAction(body: Record<string, unknown>) {
    setBusy(true)
    setError("")
    try {
      const response = await fetch("/api/learning", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: window.location.origin },
        body: JSON.stringify(body),
        cache: "no-store",
      })
      const result = await response.json()
      if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "Action failed.")
      return result
    } finally {
      setBusy(false)
    }
  }

  async function submitLesson(event: FormEvent) {
    event.preventDefault()
    try {
      await postAction({
        action: "lesson",
        title,
        sourceName: sourceName || "Owner lesson",
        content,
        confidence: Number(confidence),
      })
      setTitle("")
      setSourceName("")
      setContent("")
      await load()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Unable to submit lesson.")
    }
  }

  async function uploadMaterial(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    if (!file) return
    if (!["text/plain", "text/markdown", "application/json"].includes(file.type) && !/\.(txt|md|json)$/i.test(file.name)) {
      setError("Only approved plain text, Markdown, or JSON files are accepted.")
      event.target.value = ""
      return
    }
    if (file.size > 40_000) {
      setError("Training material must be 40 KB or smaller.")
      event.target.value = ""
      return
    }
    try {
      const text = await file.text()
      setContent(text)
      setSourceName(file.name)
      setTitle(file.name.replace(/\.[^.]+$/, "") || "Training material")
    } catch {
      setError("Unable to read the selected training material.")
    }
  }

  async function review(recordId: string, decision: "approve" | "reject") {
    setBusy(true)
    setError("")
    try {
      const response = await fetch(`/api/learning/${encodeURIComponent(recordId)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: window.location.origin },
        body: JSON.stringify({ decision }),
        cache: "no-store",
      })
      const result = await response.json()
      if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "Review failed.")
      await load()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Review failed.")
    } finally {
      setBusy(false)
    }
  }

  async function registerDevice() {
    try {
      const result = await postAction({ action: "register-device", label: "WHITE HACKER owner device" })
      if (result.deviceId && result.deviceToken) setEnrollment({ deviceId: result.deviceId, deviceToken: result.deviceToken })
      await load()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Device registration failed.")
    }
  }

  async function revokeDevice(deviceId: string) {
    try {
      await postAction({ action: "revoke-device", targetDeviceId: deviceId })
      await load()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Device revocation failed.")
    }
  }

  return (
    <section className="space-y-6">
      <header className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
        <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-cyan-300">MIND · Controlled learning</p>
        <h2 className="mt-2 text-xl font-semibold text-white">Training Centre</h2>
        <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-400">
          Lessons and observations remain proposed until owner approval. Approved knowledge is provenance-bound and versioned.
        </p>
      </header>

      {error && <p role="alert" className="rounded-xl border border-rose-400/20 bg-rose-400/[0.06] px-4 py-3 text-sm text-rose-200">{error}</p>}

      <div className="grid gap-4 sm:grid-cols-3">
        {["proposed", "approved", "rejected"].map((key) => (
          <article key={key} className="rounded-2xl border border-white/10 bg-white/[0.025] p-4">
            <p className="text-[10px] uppercase tracking-[0.16em] text-slate-500">{key}</p>
            <p className="mt-2 text-2xl font-semibold text-slate-100">{snapshot?.metrics?.[key] ?? "—"}</p>
          </article>
        ))}
      </div>

      <form onSubmit={submitLesson} className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
        <h3 className="text-sm font-semibold text-white">Teach FX1</h3>
        <div className="mt-4 grid gap-4 md:grid-cols-2">
          <label className="text-xs text-slate-400">Title
            <input required maxLength={160} value={title} onChange={(event) => setTitle(event.target.value)} className="mt-2 w-full rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
          </label>
          <label className="text-xs text-slate-400">Source name
            <input required maxLength={255} value={sourceName} onChange={(event) => setSourceName(event.target.value)} className="mt-2 w-full rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
          </label>
        </div>
        <label className="mt-4 block text-xs text-slate-400">Approved text or training material
          <textarea required maxLength={32000} value={content} onChange={(event) => setContent(event.target.value)} rows={8} className="mt-2 w-full rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
        </label>
        <div className="mt-4 flex flex-wrap items-end gap-3">
          <label className="text-xs text-slate-400">Initial confidence
            <input type="number" min="0" max="1" step="0.05" value={confidence} onChange={(event) => setConfidence(event.target.value)} className="mt-2 block w-28 rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
          </label>
          <label className="text-xs text-slate-400">Upload text file
            <input type="file" accept=".txt,.md,.json,text/plain,text/markdown,application/json" onChange={uploadMaterial} className="mt-2 block text-xs text-slate-300" />
          </label>
          <button type="submit" disabled={busy} className="min-h-11 rounded-xl bg-cyan-300 px-4 text-sm font-semibold text-slate-950 disabled:opacity-50">Submit for approval</button>
        </div>
      </form>

      <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white">Knowledge review</h3>
          <button type="button" onClick={() => void load()} className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-300">Refresh</button>
        </div>
        <div className="mt-4 space-y-3">
          {snapshot?.records.map((record) => (
            <article key={record.recordId} className="rounded-xl border border-white/10 p-4">
              <div className="flex flex-wrap justify-between gap-3">
                <div>
                  <p className="text-sm font-medium text-slate-100">{record.title}</p>
                  <p className="mt-1 text-xs text-slate-500">{record.status} · {record.kind} · v{record.version} · confidence {record.confidence}</p>
                  <p className="mt-1 break-all text-[10px] text-slate-600">sha256 {record.sourceSha256}</p>
                </div>
                {record.status === "proposed" && (
                  <div className="flex gap-2">
                    <button type="button" disabled={busy} onClick={() => void review(record.recordId, "approve")} className="rounded-lg bg-emerald-400 px-3 py-2 text-xs font-semibold text-slate-950">Approve</button>
                    <button type="button" disabled={busy} onClick={() => void review(record.recordId, "reject")} className="rounded-lg border border-rose-300/30 px-3 py-2 text-xs text-rose-200">Reject</button>
                  </div>
                )}
              </div>
              <p className="mt-3 max-h-28 overflow-auto whitespace-pre-wrap text-xs leading-5 text-slate-300">{record.content}</p>
            </article>
          ))}
          {!snapshot?.records.length && <p className="text-xs text-slate-500">No learning records yet.</p>}
        </div>
      </section>

      <section className="grid gap-4 md:grid-cols-2">
        <article className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
          <h3 className="text-sm font-semibold text-white">Registered devices</h3>
          <button type="button" onClick={() => void registerDevice()} disabled={busy} className="mt-3 rounded-lg border border-cyan-300/30 px-3 py-2 text-xs text-cyan-200">Register another device</button>
          {enrollment && (
            <p className="mt-3 break-all rounded-lg border border-amber-300/20 bg-amber-300/[0.06] p-3 text-[10px] text-amber-100">
              Configure this deployment securely: FX1_DEVICE_ID={enrollment.deviceId}; FX1_DEVICE_TOKEN={enrollment.deviceToken}
            </p>
          )}
          <div className="mt-4 space-y-2">
            {snapshot?.devices.map((device) => (
              <div key={device.deviceId} className="flex items-center justify-between gap-3 rounded-xl border border-white/10 px-3 py-3">
                <div className="min-w-0">
                  <p className="truncate text-xs text-slate-200">{device.label}</p>
                  <p className="mt-1 break-all text-[10px] text-slate-600">{device.deviceId}</p>
                </div>
                {!device.revokedAt && <button type="button" onClick={() => void revokeDevice(device.deviceId)} className="shrink-0 rounded-lg border border-rose-300/30 px-2 py-1.5 text-[10px] text-rose-200">Revoke</button>}
              </div>
            ))}
          </div>
        </article>

        <article className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
          <h3 className="text-sm font-semibold text-white">Learning history</h3>
          <div className="mt-4 max-h-64 space-y-2 overflow-auto">
            {snapshot?.events.map((event) => (
              <div key={event.eventId} className="rounded-lg border border-white/[0.07] px-3 py-2">
                <p className="text-xs text-slate-300">{event.action}</p>
                <p className="mt-1 text-[10px] text-slate-600">{new Date(event.createdAt).toLocaleString()}</p>
              </div>
            ))}
            {!snapshot?.events.length && <p className="text-xs text-slate-500">No learning events yet.</p>}
          </div>
        </article>
      </section>
    </section>
  )
}
