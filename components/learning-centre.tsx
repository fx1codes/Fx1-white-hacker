"use client"

import { useEffect, useState, type ChangeEvent, type FormEvent } from "react"

type LearningRecord = {
  recordId: string
  kind: "lesson" | "correction" | "observation" | "instruction"
  status: "proposed" | "approved" | "rejected"
  title: string
  content: string
  sourceName: string
  category: string
  confidence: number
  version: number
  sourceSha256: string
  createdAt: string
  updatedAt: string
}

type Snapshot = {
  records: LearningRecord[]
  devices: Array<{ deviceId: string; label: string; lastSeenAt: string | null; revokedAt: string | null }>
  events: Array<{ eventId: string; action: string; detail: Record<string, unknown>; createdAt: string }>
  interactions: Array<{ interactionId: string; prompt: string; answer: string; provider: string; model: string; createdAt: string }>
  metrics: Record<string, number>
}

export function LearningCentre() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null)
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)
  const [title, setTitle] = useState("")
  const [sourceName, setSourceName] = useState("")
  const [recordKind, setRecordKind] = useState<"lesson" | "instruction">("lesson")
  const [category, setCategory] = useState("general")
  const [categoryFilter, setCategoryFilter] = useState("all")
  const [content, setContent] = useState("")
  const [confidence, setConfidence] = useState("0.8")
  const [enrollmentNotice, setEnrollmentNotice] = useState("")
  const [observation, setObservation] = useState("")
  const [feedbackCategory, setFeedbackCategory] = useState<"helpful" | "incorrect" | "incomplete">("incorrect")
  const [feedbackNote, setFeedbackNote] = useState("")
  const [correctionTitle, setCorrectionTitle] = useState("")
  const [correctionContent, setCorrectionContent] = useState("")
  const [supersedesId, setSupersedesId] = useState("")
  const [brainPrompt, setBrainPrompt] = useState("")
  const [brainAnswer, setBrainAnswer] = useState("")
  const [knowledgeSearch, setKnowledgeSearch] = useState("")

  const visibleRecords = (snapshot?.records ?? []).filter((record) =>
    `${record.title} ${record.content} ${record.sourceName} ${record.kind} ${record.status}`
      .toLocaleLowerCase().includes(knowledgeSearch.trim().toLocaleLowerCase()),
  ).filter((record) => categoryFilter === "all" || record.category === categoryFilter)
  const categories = [...new Set((snapshot?.records ?? []).map((record) => record.category))].sort()

  async function load() {
    try {
      const result = await fetchSnapshot()
      setError("")
      setSnapshot(result)
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Unable to load learning data.")
    }
  }

  async function fetchSnapshot(): Promise<Snapshot> {
    const response = await fetch("/api/learning", { cache: "no-store" })
    const result = await response.json()
    if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "Unable to load learning data.")
    return result
  }

  useEffect(() => {
    let active = true
    void fetchSnapshot().then((result) => {
      if (!active) return
      setError("")
      setSnapshot(result)
    }).catch((caught: unknown) => {
      if (!active) return
      setError(caught instanceof Error ? caught.message : "Unable to load learning data.")
    })
    return () => { active = false }
  }, [])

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
        action: recordKind,
        title,
        sourceName: sourceName || "Owner lesson",
        content,
        confidence: Number(confidence),
        category,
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

  async function removeRecord(recordId: string) {
    if (!window.confirm("Delete this learning record? Its content will be erased; the audit will retain its ID and source hash.")) return
    setBusy(true)
    setError("")
    try {
      const response = await fetch(`/api/learning/${encodeURIComponent(recordId)}`, {
        method: "DELETE",
        headers: { Origin: window.location.origin },
        cache: "no-store",
      })
      const result = await response.json()
      if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "Delete failed.")
      await load()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Delete failed.")
    } finally {
      setBusy(false)
    }
  }

  async function registerDevice() {
    if (!window.confirm("Register this browser as an FX1 device? Its one-time credential will be copied to the clipboard. Continue only on a trusted owner device.")) return
    try {
      const result = await postAction({ action: "register-device", label: "WHITE HACKER owner device" })
      if (typeof result.deviceId === "string" && typeof result.deviceToken === "string") {
        await navigator.clipboard.writeText(`FX1_DEVICE_ID=${result.deviceId}\nFX1_DEVICE_TOKEN=${result.deviceToken}`)
        setEnrollmentNotice("One-time device credential copied. Install it directly into the deployment secret manager now; it is not retained in page state. If clipboard copy failed, revoke this device and enroll it again.")
      }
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

  async function submitObservation(event: FormEvent) {
    event.preventDefault()
    try {
      await postAction({
        action: "observation",
        title: "Owner-provided observation",
        sourceName: "Manual owner observation",
        content: observation,
        confidence: Number(confidence),
      })
      setObservation("")
      await load()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Unable to submit observation.")
    }
  }

  async function submitFeedback(event: FormEvent) {
    event.preventDefault()
    try {
      await postAction({
        action: "feedback",
        category: feedbackCategory,
        note: feedbackNote,
        ...(correctionContent.trim() ? {
          correction: {
            title: correctionTitle,
            content: correctionContent,
            sourceName: "Owner correction",
            confidence: Number(confidence),
            category,
            ...(supersedesId ? { supersedesId } : {}),
          },
        } : {}),
      })
      setFeedbackNote("")
      setCorrectionTitle("")
      setCorrectionContent("")
      setSupersedesId("")
      await load()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Unable to submit feedback.")
    }
  }

  async function submitBrainQuery(event: FormEvent) {
    event.preventDefault()
    try {
      const result = await postAction({ action: "brain-query", prompt: brainPrompt })
      const message = result.message
      if (message && typeof message.content === "string") setBrainAnswer(message.content)
      setBrainPrompt("")
      await load()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Brain query failed.")
    }
  }

  return (
    <section className="space-y-6">
      <header className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
        <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-cyan-300">MIND · Controlled learning</p>
        <h2 className="mt-2 text-xl font-semibold text-white">Training Centre</h2>
        <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-400">
          Lessons and manual owner observations remain proposed until approval. Approved knowledge is provenance-bound and versioned. No background camera, microphone, or environmental collection is connected to learning.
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
          <label className="text-xs text-slate-400">What should FX1 learn?
            <select value={recordKind} onChange={(event) => setRecordKind(event.target.value as typeof recordKind)} className="mt-2 w-full rounded-xl border border-white/10 bg-[#0a1320] px-3 py-3 text-sm text-white">
              <option value="lesson">Reference knowledge</option>
              <option value="instruction">Persistent personal instruction</option>
            </select>
          </label>
          <label className="text-xs text-slate-400">Category
            <input required maxLength={40} pattern="[A-Za-z0-9][A-Za-z0-9 _-]{0,39}" value={category} onChange={(event) => setCategory(event.target.value)} placeholder="general" className="mt-2 w-full rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
          </label>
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
          <button type="submit" disabled={busy} className="min-h-11 rounded-xl bg-cyan-300 px-4 text-sm font-semibold text-slate-950 disabled:opacity-50">Submit {recordKind} for approval</button>
        </div>
      </form>

      <form onSubmit={submitObservation} className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
        <h3 className="text-sm font-semibold text-white">Record an authorized observation</h3>
        <p className="mt-1 text-xs leading-5 text-slate-500">Manual text only. Sensor observations are not collected by this workflow.</p>
        <textarea required maxLength={32000} value={observation} onChange={(event) => setObservation(event.target.value)} rows={4} className="mt-4 w-full rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
        <button type="submit" disabled={busy} className="mt-3 min-h-10 rounded-xl border border-cyan-300/30 px-4 text-xs text-cyan-200 disabled:opacity-50">Submit observation for review</button>
      </form>

      <form onSubmit={submitFeedback} className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
        <h3 className="text-sm font-semibold text-white">Feedback and corrections</h3>
        <div className="mt-4 grid gap-4 md:grid-cols-2">
          <label className="text-xs text-slate-400">Evaluation
            <select value={feedbackCategory} onChange={(event) => setFeedbackCategory(event.target.value as typeof feedbackCategory)} className="mt-2 w-full rounded-xl border border-white/10 bg-[#0a1320] px-3 py-3 text-sm text-white">
              <option value="incorrect">Incorrect</option>
              <option value="incomplete">Incomplete</option>
              <option value="helpful">Helpful</option>
            </select>
          </label>
          <label className="text-xs text-slate-400">Revise approved knowledge (optional)
            <select value={supersedesId} onChange={(event) => setSupersedesId(event.target.value)} disabled={feedbackCategory === "helpful"} className="mt-2 w-full rounded-xl border border-white/10 bg-[#0a1320] px-3 py-3 text-sm text-white">
              <option value="">New correction</option>
              {snapshot?.records.filter((record) => record.status === "approved").map((record) => <option key={record.recordId} value={record.recordId}>{record.title} · v{record.version}</option>)}
            </select>
          </label>
        </div>
        <label className="mt-4 block text-xs text-slate-400">Feedback note
          <textarea required maxLength={4000} value={feedbackNote} onChange={(event) => setFeedbackNote(event.target.value)} rows={3} className="mt-2 w-full rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
        </label>
        {feedbackCategory !== "helpful" && (
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <label className="text-xs text-slate-400">Correction title
              <input value={correctionTitle} maxLength={160} onChange={(event) => setCorrectionTitle(event.target.value)} className="mt-2 w-full rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
            </label>
            <label className="text-xs text-slate-400">Corrected knowledge (optional)
              <textarea value={correctionContent} maxLength={32000} onChange={(event) => setCorrectionContent(event.target.value)} rows={3} className="mt-2 w-full rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
            </label>
          </div>
        )}
        <button type="submit" disabled={busy} className="mt-4 min-h-10 rounded-xl border border-cyan-300/30 px-4 text-xs text-cyan-200 disabled:opacity-50">Save feedback</button>
      </form>

      <form onSubmit={submitBrainQuery} className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
        <h3 className="text-sm font-semibold text-white">Ask FX1 Brain</h3>
        <p className="mt-1 text-xs leading-5 text-slate-500">Brain retrieves owner-approved notes only. Provider status comes from SHADOWCORE.</p>
        <div className="mt-4 flex flex-col gap-3 sm:flex-row">
          <input required maxLength={12000} value={brainPrompt} onChange={(event) => setBrainPrompt(event.target.value)} placeholder="Ask a question to test what FX1 remembers" className="min-h-11 flex-1 rounded-xl border border-white/10 bg-black/20 px-3 text-sm text-white" />
          <button type="submit" disabled={busy} className="min-h-11 rounded-xl bg-cyan-300 px-4 text-sm font-semibold text-slate-950 disabled:opacity-50">Ask Brain</button>
        </div>
        {brainAnswer && <p className="mt-4 whitespace-pre-wrap rounded-xl border border-white/[0.07] p-4 text-sm leading-6 text-slate-200">{brainAnswer}</p>}
      </form>

      <section className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white">Knowledge review</h3>
          <button type="button" onClick={() => void load()} className="rounded-lg border border-white/10 px-3 py-2 text-xs text-slate-300">Refresh</button>
        </div>
        <label className="mt-3 block text-xs text-slate-400">Search stored learning
          <input value={knowledgeSearch} onChange={(event) => setKnowledgeSearch(event.target.value)} placeholder="Search titles, content, source, status" className="mt-2 w-full rounded-xl border border-white/10 bg-black/20 px-3 py-3 text-sm text-white" />
        </label>
        <label className="mt-3 block text-xs text-slate-400">Filter by category
          <select value={categoryFilter} onChange={(event) => setCategoryFilter(event.target.value)} className="mt-2 w-full rounded-xl border border-white/10 bg-[#0a1320] px-3 py-3 text-sm text-white">
            <option value="all">All categories</option>
            {categories.map((item) => <option key={item} value={item}>{item}</option>)}
          </select>
        </label>
        <div className="mt-4 space-y-3">
          {visibleRecords.map((record) => (
            <article key={record.recordId} className="rounded-xl border border-white/10 p-4">
              <div className="flex flex-wrap justify-between gap-3">
                <div>
                  <p className="text-sm font-medium text-slate-100">{record.title}</p>
                  <p className="mt-1 text-xs text-slate-500">{record.status} · {record.kind} · {record.category} · v{record.version} · confidence {record.confidence}</p>
                  <p className="mt-1 text-[10px] text-slate-600">Updated {new Date(record.updatedAt).toLocaleString()}</p>
                  <p className="mt-1 break-all text-[10px] text-slate-600">sha256 {record.sourceSha256}</p>
                </div>
                {record.status === "proposed" && (
                  <div className="flex gap-2">
                    <button type="button" disabled={busy} onClick={() => void review(record.recordId, "approve")} className="rounded-lg bg-emerald-400 px-3 py-2 text-xs font-semibold text-slate-950">Approve</button>
                    <button type="button" disabled={busy} onClick={() => void review(record.recordId, "reject")} className="rounded-lg border border-rose-300/30 px-3 py-2 text-xs text-rose-200">Reject</button>
                  </div>
                )}
                <button type="button" disabled={busy} onClick={() => void removeRecord(record.recordId)} className="rounded-lg border border-rose-300/30 px-3 py-2 text-xs text-rose-200">Delete</button>
              </div>
              <p className="mt-3 max-h-28 overflow-auto whitespace-pre-wrap text-xs leading-5 text-slate-300">{record.content}</p>
            </article>
          ))}
          {!visibleRecords.length && <p className="text-xs text-slate-500">{knowledgeSearch ? "No matching learning records." : "No learning records yet."}</p>}
        </div>
      </section>

      <section className="grid gap-4 md:grid-cols-2">
        <article className="rounded-2xl border border-white/10 bg-white/[0.025] p-5">
          <h3 className="text-sm font-semibold text-white">Registered devices</h3>
          <button type="button" onClick={() => void registerDevice()} disabled={busy} className="mt-3 rounded-lg border border-cyan-300/30 px-3 py-2 text-xs text-cyan-200">Register another device</button>
          {enrollmentNotice && <p role="status" className="mt-3 rounded-lg border border-amber-300/20 bg-amber-300/[0.06] p-3 text-[10px] text-amber-100">{enrollmentNotice}</p>}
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
            {snapshot?.interactions.map((interaction) => (
              <div key={interaction.interactionId} className="rounded-lg border border-cyan-300/10 px-3 py-2">
                <p className="text-[10px] uppercase tracking-wide text-cyan-200">Conversation · {interaction.provider}/{interaction.model}</p>
                <p className="mt-1 text-xs text-slate-300">You: {interaction.prompt}</p>
                <p className="mt-1 line-clamp-3 whitespace-pre-wrap text-xs text-slate-400">FX1: {interaction.answer}</p>
                <p className="mt-1 text-[10px] text-slate-600">{new Date(interaction.createdAt).toLocaleString()}</p>
              </div>
            ))}
            {snapshot?.events.map((event) => (
              <div key={event.eventId} className="rounded-lg border border-white/[0.07] px-3 py-2">
                <p className="text-xs text-slate-300">{event.action}</p>
                {typeof event.detail.recordId === "string" && <p className="mt-1 break-all font-mono text-[10px] text-slate-600">record {event.detail.recordId}</p>}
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
