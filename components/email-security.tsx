"use client"

import { ChangeEvent, FormEvent, useState } from "react"

const sections = [
  "Email Security Overview",
  "Email Authentication Analyzer",
  "Spoofing Simulation Lab",
  "Domain Assessment",
  "Email Header Analyzer",
  "Security Findings",
  "Reports & History",
  "Settings",
] as const

type Section = (typeof sections)[number]
type Result = Record<string, unknown>
type HistoryRecord = {
  record_id: string
  record_type: string
  target: string
  scope: string
  created_at: string
  payload: Result
}

const fieldClass =
  "mt-2 w-full rounded-xl border border-white/10 bg-[#07132e] px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-[#7da5ff]"
const buttonClass =
  "rounded-xl bg-[#0504AA] px-4 py-2.5 text-sm font-medium text-white transition hover:bg-[#1716c8] disabled:cursor-not-allowed disabled:opacity-50"
const secondaryButtonClass =
  "rounded-xl border border-white/15 px-4 py-2.5 text-sm font-medium text-slate-200 transition hover:bg-white/5"

async function requestApi<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`/api/email-security/${path}`, {
    ...options,
    cache: "no-store",
    headers: {
      ...(options?.body ? { "Content-Type": "application/json" } : {}),
      ...options?.headers,
    },
  })
  if (!response.ok) {
    const error = (await response.json().catch(() => null)) as { detail?: string } | null
    throw new Error(error?.detail ?? `Request failed with status ${response.status}.`)
  }
  return response.json() as Promise<T>
}

function asObject(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {}
}

function Findings({ value }: { value: unknown }) {
  const findings = Array.isArray(value) ? value.map(asObject) : []
  if (!findings.length) {
    return <p className="text-sm text-slate-400">No findings were returned for this result.</p>
  }
  return (
    <div className="space-y-3">
      {findings.map((item, index) => (
        <article key={`${String(item.title)}-${index}`} className="rounded-xl border border-white/10 bg-[#07132e] p-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-full border border-amber-400/20 bg-amber-400/10 px-2 py-1 text-[10px] uppercase tracking-wide text-amber-200">
              {String(item.severity ?? "info")}
            </span>
            <h4 className="text-sm font-medium text-white">{String(item.title ?? "Finding")}</h4>
          </div>
          <p className="mt-2 text-sm text-slate-400">{String(item.recommendation ?? "")}</p>
        </article>
      ))}
    </div>
  )
}

function JsonBlock({ value }: { value: Result }) {
  return (
    <pre className="max-h-[28rem] overflow-auto rounded-xl border border-white/10 bg-[#050b1c] p-4 text-xs leading-5 text-slate-300">
      {JSON.stringify(value, null, 2)}
    </pre>
  )
}

export function EmailSecurity() {
  const [section, setSection] = useState<Section>("Email Security Overview")
  const [domain, setDomain] = useState("")
  const [scope, setScope] = useState("")
  const [selectors, setSelectors] = useState("")
  const [authorized, setAuthorized] = useState(false)
  const [confirmAssessment, setConfirmAssessment] = useState(false)
  const [domainResult, setDomainResult] = useState<Result | null>(null)
  const [simulationResult, setSimulationResult] = useState<Result | null>(null)
  const [headerResult, setHeaderResult] = useState<Result | null>(null)
  const [headers, setHeaders] = useState("")
  const [fromAddress, setFromAddress] = useState("executive@company.test")
  const [recipient, setRecipient] = useState("analyst@company.test")
  const [envelopeDomain, setEnvelopeDomain] = useState("mail.example.test")
  const [dkimDomain, setDkimDomain] = useState("example.test")
  const [spfAuthenticated, setSpfAuthenticated] = useState(false)
  const [dkimAuthenticated, setDkimAuthenticated] = useState(false)
  const [dmarcPolicy, setDmarcPolicy] = useState("reject")
  const [history, setHistory] = useState<HistoryRecord[]>([])
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)

  function runTask<T>(task: () => Promise<T>, onResult: (value: T) => void) {
    setError("")
    setBusy(true)
    void task()
      .then(onResult)
      .catch((reason: unknown) => {
        setError(reason instanceof Error ? reason.message : "The request failed.")
      })
      .finally(() => setBusy(false))
  }

  function assessDomain(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    runTask(
      () =>
        requestApi<Result>("domains/assess", {
          method: "POST",
          body: JSON.stringify({
            domain,
            scope,
            authorized,
            confirm_assessment: confirmAssessment,
            dkim_selectors: selectors
              .split(",")
              .map((selector) => selector.trim())
              .filter(Boolean),
          }),
        }),
      setDomainResult,
    )
  }

  function runSimulation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    runTask(
      () =>
        requestApi<Result>("simulations", {
          method: "POST",
          body: JSON.stringify({
            from_address: fromAddress,
            recipient,
            envelope_domain: envelopeDomain,
            dkim_domain: dkimDomain,
            spf_authenticated: spfAuthenticated,
            dkim_authenticated: dkimAuthenticated,
            dmarc_policy: dmarcPolicy,
          }),
        }),
      setSimulationResult,
    )
  }

  function analyzeHeaders(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    runTask(
      () =>
        requestApi<Result>("headers/analyze", {
          method: "POST",
          body: JSON.stringify({ content: headers }),
        }),
      setHeaderResult,
    )
  }

  function loadHistory() {
    runTask(
      () => requestApi<{ records: HistoryRecord[] }>("history"),
      (result) => setHistory(result.records),
    )
  }

  function selectSection(next: Section) {
    setSection(next)
    setError("")
    if (next === "Reports & History") loadHistory()
  }

  async function loadHeaderFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    if (!file) return
    if (file.size > 32_768) {
      setError("Choose an email file smaller than 32 KB.")
      return
    }
    try {
      setHeaders(await file.text())
      setError("")
    } catch {
      setError("The selected file could not be read.")
    }
  }

  async function downloadReport(recordId: string, format: "json" | "pdf") {
    setError("")
    try {
      const response = await fetch(
        `/api/email-security/reports/${encodeURIComponent(recordId)}?format=${format}`,
        { cache: "no-store" },
      )
      if (!response.ok) {
        const detail = (await response.json().catch(() => null)) as { detail?: string } | null
        throw new Error(detail?.detail ?? `Download failed with status ${response.status}.`)
      }
      const blob = await response.blob()
      const objectUrl = URL.createObjectURL(blob)
      const anchor = document.createElement("a")
      anchor.href = objectUrl
      anchor.download = `fx1-email-report-${recordId}.${format}`
      anchor.click()
      URL.revokeObjectURL(objectUrl)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Report download failed.")
    }
  }

  const latest = domainResult ?? simulationResult ?? headerResult
  const resultFindings = latest ? latest.findings : []

  return (
    <section className="mx-auto max-w-[1500px]">
      <div className="mb-6 flex flex-wrap gap-2">
        {sections.map((item) => (
          <button
            key={item}
            className={`rounded-xl px-3 py-2 text-xs transition ${
              item === section
                ? "bg-[#0504AA] text-white"
                : "border border-white/10 bg-white/[0.03] text-slate-400 hover:text-white"
            }`}
            onClick={() => selectSection(item)}
          >
            {item}
          </button>
        ))}
      </div>

      {error && (
        <div role="alert" className="mb-5 rounded-xl border border-rose-400/30 bg-rose-400/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {section === "Email Security Overview" && (
        <div className="space-y-5">
          <div className="rounded-2xl border border-[#243b76] bg-[#0b1d43] p-6">
            <p className="text-xs font-medium uppercase tracking-[0.16em] text-[#7da5ff]">Email security</p>
            <h2 className="mt-2 text-2xl font-semibold text-white">Assess configuration. Simulate safely.</h2>
            <p className="mt-3 max-w-3xl text-sm leading-6 text-slate-300">
              Check authorized domain DNS records, analyze pasted headers, or run a synthetic DMARC exercise.
              Simulations never send mail; domain checks query public DNS only after you confirm authorization.
            </p>
          </div>
          <div className="grid gap-4 md:grid-cols-3">
            {[
              ["Domain assessments", "No live count until the assessment history loads."],
              ["Spoofing simulation", "Synthetic .test identities only; SMTP is never contacted."],
              ["Stored evidence", "Headers are masked; raw headers and message bodies are not retained."],
            ].map(([title, detail]) => (
              <article key={title} className="rounded-2xl border border-white/10 bg-[#0a1630] p-5">
                <h3 className="font-medium text-white">{title}</h3>
                <p className="mt-2 text-sm text-slate-400">{detail}</p>
              </article>
            ))}
          </div>
          <button className={buttonClass} onClick={() => selectSection("Domain Assessment")}>Start authorized domain assessment</button>
        </div>
      )}

      {(section === "Domain Assessment" || section === "Email Authentication Analyzer") && (
        <div className="grid gap-5 xl:grid-cols-[minmax(320px,0.8fr)_minmax(0,1.2fr)]">
          <form onSubmit={assessDomain} className="space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
            <div>
              <h2 className="text-lg font-semibold text-white">Authorized domain assessment</h2>
              <p className="mt-1 text-sm text-slate-400">DNS checks only: SPF, supplied DKIM selectors, DMARC, and MX.</p>
            </div>
            <label className="block text-xs text-slate-400">Target domain
              <input required value={domain} onChange={(event) => setDomain(event.target.value)} placeholder="example.com" className={fieldClass} />
            </label>
            <label className="block text-xs text-slate-400">Assessment scope
              <textarea required minLength={10} maxLength={500} value={scope} onChange={(event) => setScope(event.target.value)} placeholder="Describe the domain and mail configuration in scope." className={`${fieldClass} min-h-24`} />
            </label>
            <label className="block text-xs text-slate-400">Known DKIM selectors (comma-separated; no discovery)
              <input value={selectors} onChange={(event) => setSelectors(event.target.value)} placeholder="selector1, selector2" className={fieldClass} />
            </label>
            <label className="flex gap-3 text-sm text-slate-300">
              <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} />
              I own this domain or have explicit permission to assess it.
            </label>
            <label className="flex gap-3 text-sm text-slate-300">
              <input type="checkbox" checked={confirmAssessment} onChange={(event) => setConfirmAssessment(event.target.checked)} />
              I confirm the target and scope above before the DNS assessment runs.
            </label>
            <button disabled={busy || !authorized || !confirmAssessment} className={buttonClass}>
              {busy ? "Checking DNS…" : "Run DNS assessment"}
            </button>
            <p className="text-xs text-slate-500">Each run makes bounded public DNS queries. No mail is sent.</p>
          </form>
          <div className="space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
            <h3 className="font-semibold text-white">Assessment output</h3>
            {domainResult ? (
              <>
                <div className="flex flex-wrap gap-2 text-xs">
                  <span className="rounded-full border border-white/10 px-3 py-1.5 text-slate-300">Risk: {String(domainResult.risk)}</span>
                  <span className="rounded-full border border-white/10 px-3 py-1.5 text-slate-300">Status: {String(domainResult.assessment_status)}</span>
                  <span className="rounded-full border border-white/10 px-3 py-1.5 text-slate-300">{String(domainResult.domain)}</span>
                </div>
                <Findings value={domainResult.findings} />
                <JsonBlock value={domainResult} />
              </>
            ) : <p className="text-sm text-slate-400">No assessment has been run in this session.</p>}
          </div>
        </div>
      )}

      {section === "Spoofing Simulation Lab" && (
        <div className="grid gap-5 xl:grid-cols-[minmax(320px,0.8fr)_minmax(0,1.2fr)]">
          <form onSubmit={runSimulation} className="space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
            <div>
              <h2 className="text-lg font-semibold text-white">Synthetic sender impersonation</h2>
              <p className="mt-1 text-sm text-slate-400">Only `.test` identities are accepted. This evaluates policy inputs without transmitting email.</p>
            </div>
            <label className="block text-xs text-slate-400">Visible From address<input required value={fromAddress} onChange={(event) => setFromAddress(event.target.value)} className={fieldClass} /></label>
            <label className="block text-xs text-slate-400">Synthetic recipient<input required value={recipient} onChange={(event) => setRecipient(event.target.value)} className={fieldClass} /></label>
            <label className="block text-xs text-slate-400">Envelope sender domain<input required value={envelopeDomain} onChange={(event) => setEnvelopeDomain(event.target.value)} className={fieldClass} /></label>
            <label className="block text-xs text-slate-400">DKIM signing domain<input required value={dkimDomain} onChange={(event) => setDkimDomain(event.target.value)} className={fieldClass} /></label>
            <label className="flex gap-3 text-sm text-slate-300"><input type="checkbox" checked={spfAuthenticated} onChange={(event) => setSpfAuthenticated(event.target.checked)} />Simulated SPF authentication passes</label>
            <label className="flex gap-3 text-sm text-slate-300"><input type="checkbox" checked={dkimAuthenticated} onChange={(event) => setDkimAuthenticated(event.target.checked)} />Simulated DKIM signature verifies</label>
            <label className="block text-xs text-slate-400">DMARC policy
              <select value={dmarcPolicy} onChange={(event) => setDmarcPolicy(event.target.value)} className={fieldClass}>
                <option value="none">p=none (monitor)</option>
                <option value="quarantine">p=quarantine</option>
                <option value="reject">p=reject</option>
              </select>
            </label>
            <button disabled={busy} className={buttonClass}>{busy ? "Evaluating…" : "Run synthetic simulation"}</button>
          </form>
          <div className="space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
            <h3 className="font-semibold text-white">Simulation result</h3>
            {simulationResult ? (
              <>
                <p className="text-sm text-slate-300">Would be: <strong>{String(asObject(simulationResult.dmarc).disposition)}</strong></p>
                <p className="text-xs text-emerald-300">{String(simulationResult.mode)}</p>
                <Findings value={simulationResult.findings} />
                <JsonBlock value={simulationResult} />
              </>
            ) : <p className="text-sm text-slate-400">No simulation has been run in this session.</p>}
          </div>
        </div>
      )}

      {section === "Email Header Analyzer" && (
        <div className="grid gap-5 xl:grid-cols-2">
          <form onSubmit={analyzeHeaders} className="space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
            <h2 className="text-lg font-semibold text-white">Analyze pasted headers or an .eml file</h2>
            <label className="block text-xs text-slate-400">Import .eml (maximum 32 KB)
              <input type="file" accept=".eml,message/rfc822,text/plain" onChange={loadHeaderFile} className={`${fieldClass} file:mr-3 file:rounded-lg file:border-0 file:bg-white/10 file:px-3 file:py-1.5`} />
            </label>
            <label className="block text-xs text-slate-400">Message headers
              <textarea required maxLength={32_768} value={headers} onChange={(event) => setHeaders(event.target.value)} placeholder={"From: Sender <sender@example.test>\\nReply-To: reply@example.test\\nAuthentication-Results: mx.example.test; spf=fail"} className={`${fieldClass} min-h-64 font-mono`} />
            </label>
            <button disabled={busy || !headers.trim()} className={buttonClass}>{busy ? "Analyzing…" : "Analyze headers"}</button>
            <p className="text-xs text-slate-500">Raw headers and bodies are not retained; addresses and message identifiers are masked.</p>
          </form>
          <div className="space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
            <h3 className="font-semibold text-white">Header analysis</h3>
            {headerResult ? <><Findings value={headerResult.findings} /><JsonBlock value={headerResult} /></> : <p className="text-sm text-slate-400">No header analysis has been run.</p>}
          </div>
        </div>
      )}

      {section === "Security Findings" && (
        <div className="space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
          <h2 className="text-lg font-semibold text-white">Findings from this session</h2>
          <Findings value={resultFindings} />
          <p className="text-xs text-slate-500">Historical findings are available under Reports &amp; History.</p>
        </div>
      )}

      {section === "Reports & History" && (
        <div className="space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div><h2 className="text-lg font-semibold text-white">Reports &amp; history</h2><p className="mt-1 text-sm text-slate-400">Stored DNS assessments, synthetic simulations, and masked header summaries.</p></div>
            <button className={secondaryButtonClass} onClick={loadHistory} disabled={busy}>Refresh history</button>
          </div>
          {history.length ? history.map((record) => (
            <article key={record.record_id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/10 bg-[#07132e] p-4">
              <div><p className="text-sm font-medium text-white">{record.record_type.replaceAll("_", " ")} · {record.target}</p><p className="mt-1 text-xs text-slate-500">{new Date(record.created_at).toLocaleString()} · {record.scope}</p></div>
              <div className="flex gap-2">
                <button className={secondaryButtonClass} onClick={() => void downloadReport(record.record_id, "json")}>JSON</button>
                <button className={secondaryButtonClass} onClick={() => void downloadReport(record.record_id, "pdf")}>PDF</button>
              </div>
            </article>
          )) : <p className="text-sm text-slate-400">No saved email-security reports yet.</p>}
        </div>
      )}

      {section === "Settings" && (
        <div className="max-w-3xl space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
          <h2 className="text-lg font-semibold text-white">Email security settings</h2>
          <p className="text-sm leading-6 text-slate-300">The local service uses the server-side `FX1_LOCAL_API_TOKEN`; it is never sent to browser code. Configure the same token in `.env` before starting Next.js and the engine.</p>
          <p className="text-sm leading-6 text-slate-300">Domain authorization is a recorded operator confirmation, not automated proof of ownership. Assess only domains within your written scope.</p>
          <p className="text-sm leading-6 text-slate-300">The simulation is no-send and synthetic-only. An SMTP sink such as Mailpit is not currently connected or required. No SMTP delivery, MX relay, or external message testing is implemented.</p>
          <p className="text-sm leading-6 text-slate-300">Header analysis stores masked fields and authentication outcomes only. DNS reports contain public DNS records and the scope text you submit.</p>
        </div>
      )}
    </section>
  )
}
