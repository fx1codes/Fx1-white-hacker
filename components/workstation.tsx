"use client"

import { useEffect, useRef, useState } from "react"
import Image from "next/image"
import {
  Activity,
  ArrowUpRight,
  Bot,
  ChevronRight,
  Cpu,
  Eye,
  FileText,
  Fingerprint,
  Globe2,
  LayoutDashboard,
  LockKeyhole,
  Mail,
  Menu,
  Network,
  Radio,
  Radar,
  ScanSearch,
  ScrollText,
  Server,
  Shield,
  Smartphone,
  TerminalSquare,
  Wifi,
  X,
} from "lucide-react"
import { AICommandCenter } from "@/components/ai-command-center"
import { AssessmentWorkspace } from "@/components/assessment-workspace"
import { CryptographyLab } from "@/components/cryptography-lab"
import { EmailSecurity } from "@/components/email-security"
import { OsintIntelligence } from "@/components/osint-intelligence"
import { LearningCentre } from "@/components/learning-centre"
import { ShadowcoreStatusCard } from "@/components/shadowcore-status-card"
import { TerminalPanel } from "@/components/terminal-panel"
import {
  fetchShadowcoreDashboardStatus,
  startShadowcoreStatusPolling,
  type ShadowcoreDashboardStatus,
} from "@/lib/shadowcore-dashboard"

const logoUrl = "https://hebbkx1anhila5yf.public.blob.vercel-storage.com/IMG_7557-mfcafqXEYoqcW9xPLDI9yJ6QVCa4Vu.jpeg"

const modules = [
  { name: "Network Analysis", detail: "Inventory, paths, exposure", icon: Network },
  { name: "Web & API Security", detail: "Endpoint and control checks", icon: Globe2 },
  { name: "Password Auditing", detail: "Hash and policy review", icon: LockKeyhole },
  { name: "Wireless Security", detail: "Authorized radio assessment", icon: Wifi },
  { name: "Android Security", detail: "APK and runtime review", icon: Smartphone },
  { name: "Digital Forensics", detail: "Evidence triage and timeline", icon: Fingerprint },
]

const navItems = [
  { label: "Command Center", icon: LayoutDashboard, available: true },
  { label: "Assessment Workspace", icon: ScanSearch, available: true },
  { label: "Cryptography Lab", icon: Fingerprint, available: true },
  { label: "Security Modules", icon: ScanSearch, available: false },
  { label: "Findings & Evidence", icon: Shield, available: false },
  { label: "Reports", icon: FileText, available: false },
  { label: "AI Analyst", icon: Bot, available: true },
  { label: "Training Centre", icon: Fingerprint, available: true },
  { label: "Email Security", icon: Mail, available: true },
  { label: "OSINT Intelligence", icon: Radar, available: true },
]

const organPanels = [
  { name: "HEART", title: "Access gate", detail: "Server-side dashboard guard", state: "Protected route", icon: Shield, active: true },
  { name: "MIND", title: "Evidence memory", detail: "Evidence persistence service", state: "Not connected", icon: Fingerprint, active: false },
  { name: "BRAIN", title: "Analysis", detail: "Subsystem health telemetry", state: "No health feed", icon: Bot, active: false },
  { name: "EYES", title: "Visual sensing", detail: "Camera authorization", state: "Not integrated", icon: Eye, active: false },
  { name: "EARS", title: "Audio sensing", detail: "Microphone authorization", state: "Not integrated", icon: Radio, active: false },
  { name: "MOUTH", title: "Command surface", detail: "Authenticated execution API", state: "Not connected", icon: TerminalSquare, active: false },
  { name: "WORKERS", title: "Job orchestration", detail: "Dispatch and worker health", state: "Not connected", icon: Cpu, active: false },
]

type EngineConnection = {
  online: boolean
  authenticated: boolean | null
  version: string | null
  lastSuccessfulCheck: string | null
  error: string | null
}

const initialEngineConnection: EngineConnection = {
  online: false,
  authenticated: null,
  version: null,
  lastSuccessfulCheck: null,
  error: "Connection has not been tested yet.",
}

const initialShadowcoreStatus: ShadowcoreDashboardStatus = { state: "loading" }

async function checkEngineConnection(): Promise<EngineConnection> {
  try {
    const response = await fetch("/api/engine/status", {
      cache: "no-store",
      headers: { "Cache-Control": "no-store" },
    })
    const result = (await response.json().catch(() => ({}))) as {
      status?: string
      version?: string
      detail?: string
    }

    if (response.ok && result.status === "ready") {
      return {
        online: true,
        authenticated: true,
        version: result.version ?? null,
        lastSuccessfulCheck: new Date().toISOString(),
        error: null,
      }
    }

    return {
      online: false,
      authenticated: response.status === 401 ? false : null,
      version: null,
      lastSuccessfulCheck: null,
      error: result.detail ?? `Engine connection failed (HTTP ${response.status}).`,
    }
  } catch {
    return {
      online: false,
      authenticated: null,
      version: null,
      lastSuccessfulCheck: null,
      error: "Dashboard could not reach its local engine connection endpoint.",
    }
  }
}

function StatusPill({ online }: { online: boolean }) {
  return (
    <span
      className={`inline-flex items-center gap-2 rounded-full border px-2.5 py-1 text-[10px] font-medium uppercase tracking-[0.12em] ${
        online
          ? "border-emerald-300/20 bg-emerald-300/[0.07] text-emerald-200"
          : "border-amber-300/20 bg-amber-300/[0.06] text-amber-200"
      }`}
    >
      <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />
      {online ? "Authenticated" : "Unavailable"}
    </span>
  )
}

export function Workstation() {
  const [activeNav, setActiveNav] = useState("Command Center")
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [engineConnection, setEngineConnection] = useState(initialEngineConnection)
  const [shadowcoreStatus, setShadowcoreStatus] = useState(initialShadowcoreStatus)
  const [checkingEngine, setCheckingEngine] = useState(false)
  const [signOutError, setSignOutError] = useState("")
  const mobileNavTriggerRef = useRef<HTMLButtonElement>(null)
  const mobileNavCloseRef = useRef<HTMLButtonElement>(null)
  const engineConnected = engineConnection.online && engineConnection.authenticated === true

  useEffect(() => {
    let active = true
    const refreshConnection = async () => {
      const result = await checkEngineConnection()
      if (active) {
        setEngineConnection((previous) => ({
          ...result,
          lastSuccessfulCheck: result.lastSuccessfulCheck ?? previous.lastSuccessfulCheck,
        }))
      }
    }
    void refreshConnection()
    const intervalId = window.setInterval(() => void refreshConnection(), 30_000)
    return () => {
      active = false
      window.clearInterval(intervalId)
    }
  }, [])

  useEffect(() => startShadowcoreStatusPolling({
    load: (signal) => fetchShadowcoreDashboardStatus({ signal }),
    onStatus: setShadowcoreStatus,
  }), [])

  async function testEngineConnection() {
    setCheckingEngine(true)
    const result = await checkEngineConnection()
    setEngineConnection((previous) => ({
      ...result,
      lastSuccessfulCheck: result.lastSuccessfulCheck ?? previous.lastSuccessfulCheck,
    }))
    setCheckingEngine(false)
  }

  function openMobileNavigation() {
    setMobileNavOpen(true)
    window.requestAnimationFrame(() => mobileNavCloseRef.current?.focus())
  }

  function closeMobileNavigation() {
    setMobileNavOpen(false)
    if (window.matchMedia("(max-width: 1023px)").matches) {
      window.requestAnimationFrame(() => mobileNavTriggerRef.current?.focus())
    }
  }

  async function signOut() {
    setSignOutError("")
    try {
      const response = await fetch("/api/admin/logout", {
        method: "POST",
        headers: { Origin: window.location.origin },
        cache: "no-store",
      })
      if (!response.ok) {
        setSignOutError("Sign-out failed. Please try again.")
        return
      }
      window.location.replace("/admin-login")
    } catch {
      setSignOutError("Sign-out failed. Please try again.")
    }
  }

  const activePage =
    activeNav === "Assessment Workspace" ? (
      <AssessmentWorkspace />
    ) : activeNav === "Cryptography Lab" ? (
      <CryptographyLab />
    ) : activeNav === "Email Security" ? (
      <EmailSecurity />
    ) : activeNav === "AI Analyst" ? (
      <AICommandCenter />
    ) : activeNav === "OSINT Intelligence" ? (
      <OsintIntelligence />
    ) : activeNav === "Training Centre" ? (
      <LearningCentre />
    ) : null

  return (
    <main className="h-dvh overflow-hidden bg-[var(--background)] text-[var(--foreground)]">
      <div className="flex h-full min-h-0">
        {mobileNavOpen && (
          <button
            type="button"
            aria-label="Close navigation"
            onClick={closeMobileNavigation}
            className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"
          />
        )}

        <aside
          className={`fixed inset-y-0 left-0 z-40 flex h-dvh w-[min(84vw,19rem)] min-w-0 flex-col overflow-hidden border-r border-[var(--fx-line)] bg-[#0a1320] px-4 py-4 transition-transform duration-300 lg:static lg:w-[17rem] lg:visible lg:translate-x-0 lg:px-5 ${
            mobileNavOpen ? "visible translate-x-0" : "invisible -translate-x-full"
          }`}
        >
          <div className="flex shrink-0 items-center justify-between px-1">
            <div className="flex items-center gap-3">
              <div className="relative size-10 overflow-hidden rounded-xl border border-white/10 bg-[#07101c] shadow-[0_8px_24px_rgba(0,0,0,0.28)]">
                <Image
                  src={logoUrl}
                  alt="FX1 White Hacker logo"
                  width={40}
                  height={40}
                  unoptimized
                  className="h-full w-full object-cover object-top"
                />
              </div>
              <div>
                <p className="text-sm font-bold tracking-[0.2em] text-white">FX1</p>
                <p className="text-[9px] font-semibold uppercase tracking-[0.18em] text-[var(--fx-muted)]">White Hacker</p>
              </div>
            </div>
            <button
              ref={mobileNavCloseRef}
              type="button"
              aria-label="Close navigation"
              onClick={closeMobileNavigation}
              className="rounded-lg p-2 text-slate-400 transition hover:bg-white/[0.06] hover:text-white lg:hidden"
            >
              <X className="size-4" />
            </button>
          </div>

          <section
            aria-label="Local engine status"
            aria-live="polite"
            className="mt-6 shrink-0 rounded-2xl border border-[var(--fx-line)] bg-[var(--fx-surface)] p-4"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">Local Python engine</p>
                <p className="mt-2 text-sm font-medium text-slate-100">
                  {engineConnected ? "Connected" : engineConnection.authenticated === false ? "Authentication rejected" : "Unavailable"}
                </p>
              </div>
              <span className={`mt-1 size-2 rounded-full ${engineConnected ? "bg-emerald-300" : "bg-amber-300"}`} aria-hidden="true" />
            </div>
            <div className="mt-3 flex items-center justify-between border-t border-[var(--fx-line)] pt-3 text-[10px] text-slate-500">
              <span>{engineConnection.version ? `v${engineConnection.version}` : "Version unavailable"}</span>
              <span>{engineConnection.authenticated === true ? "Token verified" : "Not verified"}</span>
            </div>
          </section>

          <ShadowcoreStatusCard status={shadowcoreStatus} />

          <nav className="mt-7 min-h-0 flex-1 overflow-y-auto overscroll-contain pr-1" aria-label="Primary navigation">
            <p className="mb-3 px-3 text-[9px] font-semibold uppercase tracking-[0.2em] text-slate-600">Workspace</p>
            <div className="flex flex-col gap-1">
              {navItems.map((item) => {
                const Icon = item.icon
                const active = activeNav === item.label
                return (
                  <button
                    key={item.label}
                    type="button"
                    disabled={!item.available}
                    aria-current={active ? "page" : undefined}
                    title={item.available ? undefined : "This module is not connected yet"}
                    onClick={() => {
                      setActiveNav(item.label)
                      closeMobileNavigation()
                    }}
                    className={`group flex min-h-11 items-center gap-3 rounded-xl px-3 text-left text-[13px] transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${
                      active
                        ? "border border-[var(--fx-accent)]/15 bg-[var(--fx-accent)]/[0.09] font-medium text-white"
                        : "border border-transparent text-slate-400 hover:bg-white/[0.04] hover:text-slate-200"
                    }`}
                  >
                    <Icon className={`size-4 shrink-0 ${active ? "text-[var(--fx-accent)]" : "text-slate-500"}`} aria-hidden="true" />
                    <span className="min-w-0 flex-1 truncate">{item.label}</span>
                    {active && <ChevronRight className="size-3.5 text-[var(--fx-accent)]" aria-hidden="true" />}
                    {!item.available && <span className="text-[8px] uppercase tracking-wider text-slate-600">Soon</span>}
                  </button>
                )
              })}
            </div>
            <p className="mb-3 mt-8 px-3 text-[9px] font-semibold uppercase tracking-[0.2em] text-slate-600">System</p>
            <p className="px-3 text-xs leading-5 text-slate-500">
              Local workspace
              <br />
              Authenticated administrator
            </p>
          </nav>

          <div className="shrink-0 border-t border-[var(--fx-line)] pt-4">
            <div className="flex items-center gap-3">
              <div className="flex size-9 shrink-0 items-center justify-center rounded-full border border-[var(--fx-line)] bg-white/[0.04] text-[10px] font-semibold tracking-wider text-[var(--fx-accent)]">FX</div>
              <div className="min-w-0">
                <p className="truncate text-xs font-medium text-slate-200">Authorized Operator</p>
                <p className="truncate text-[10px] text-slate-500">Administrator session</p>
              </div>
              <button
                type="button"
                onClick={() => void signOut()}
                aria-label="Sign out"
                title="Sign out"
                className="ml-auto rounded-lg p-2 text-slate-500 transition hover:bg-white/[0.06] hover:text-white"
              >
                <ArrowUpRight className="size-4" />
              </button>
            </div>
            {signOutError && (
              <p role="alert" className="mt-2 text-[10px] leading-4 text-rose-300">
                {signOutError}
              </p>
            )}
          </div>
        </aside>

        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          <header className="z-10 flex min-h-[4.25rem] shrink-0 items-center justify-between border-b border-[var(--fx-line)] bg-[#0a1320]/95 px-4 backdrop-blur-xl sm:px-6 lg:min-h-[4.75rem] lg:px-9">
            <div className="flex min-w-0 items-center gap-3">
              <button
                ref={mobileNavTriggerRef}
                type="button"
                aria-label="Open navigation"
                aria-expanded={mobileNavOpen}
                onClick={openMobileNavigation}
                className="rounded-lg p-2 text-slate-400 transition hover:bg-white/[0.06] hover:text-white lg:hidden"
              >
                <Menu className="size-5" />
              </button>
              <div className="min-w-0">
                <p className="hidden text-[9px] font-semibold uppercase tracking-[0.2em] text-[var(--fx-accent)] sm:block">FX1 · Security Operations</p>
                <h1 className="mt-0.5 truncate text-base font-semibold tracking-tight text-white sm:text-lg">{activeNav}</h1>
              </div>
            </div>
            <div className="ml-3 flex shrink-0 items-center gap-2 sm:gap-3">
              <div className="hidden items-center gap-2 rounded-full border border-[var(--fx-line)] bg-white/[0.025] px-3 py-1.5 text-[10px] text-slate-400 sm:flex">
                <span className="size-1.5 rounded-full bg-emerald-300" aria-hidden="true" />
                ADMIN SESSION
              </div>
              <span className="hidden text-[10px] text-slate-600 md:block">LOCAL WORKSPACE</span>
            </div>
          </header>

          <section
            id="main-content"
            aria-label={activeNav}
            className="min-h-0 flex-1 overflow-y-auto overscroll-contain"
          >
            {activePage ? (
              <div className="mx-auto w-full max-w-[1600px] p-4 sm:p-6 lg:p-9">{activePage}</div>
            ) : (
              <div className="mx-auto w-full max-w-[1600px] p-4 sm:p-6 lg:p-9">
                <section className="relative overflow-hidden rounded-3xl border border-white/[0.09] bg-[radial-gradient(ellipse_at_82%_0%,rgba(69,214,197,0.14),transparent_34%),radial-gradient(ellipse_at_100%_100%,rgba(69,117,255,0.13),transparent_40%),linear-gradient(120deg,#0d1928,#0a1320_60%,#0b1725)] p-5 shadow-[0_24px_70px_rgba(0,0,0,0.22)] sm:p-7 lg:p-9">
                  <div className="pointer-events-none absolute -right-20 -top-32 size-80 rounded-full border border-white/[0.06]" />
                  <div className="pointer-events-none absolute -right-4 -top-16 size-52 rounded-full border border-white/[0.05]" />
                  <div className="relative max-w-3xl">
                    <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-[var(--fx-accent)]/20 bg-[var(--fx-accent)]/[0.06] px-3 py-1.5 text-[9px] font-semibold uppercase tracking-[0.18em] text-[var(--fx-accent)]">
                      <Activity className="size-3.5" aria-hidden="true" />
                      Command environment
                    </div>
                    <h2 className="max-w-2xl text-3xl font-semibold leading-[1.12] tracking-[-0.04em] text-white sm:text-4xl lg:text-5xl">
                      Clarity across every{" "}
                      <span className="block text-[var(--fx-blue)]">authorized operation.</span>
                    </h2>
                    <p className="mt-4 max-w-xl text-sm leading-6 text-slate-400 sm:text-[15px]">
                      A unified view of the WHITE HACKER workspace. Engine health is checked against the local service; other subsystem telemetry is shown only when connected.
                    </p>
                    <div className="mt-7 flex flex-wrap gap-3">
                      <button
                        type="button"
                        onClick={() => void testEngineConnection()}
                        disabled={checkingEngine}
                        aria-busy={checkingEngine}
                        className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-[var(--fx-accent)] px-4 py-2.5 text-sm font-semibold text-[#07131b] shadow-[0_8px_24px_rgba(69,214,197,0.12)] transition hover:bg-[#6be4d6] disabled:cursor-wait disabled:opacity-60"
                      >
                        <Activity className="size-4" aria-hidden="true" />
                        {checkingEngine ? "Checking engine…" : "Check local engine"}
                      </button>
                      <button
                        type="button"
                        onClick={() => setActiveNav("Assessment Workspace")}
                        className="inline-flex min-h-11 items-center gap-2 rounded-xl border border-white/10 bg-white/[0.035] px-4 py-2.5 text-sm font-medium text-slate-200 transition hover:border-white/20 hover:bg-white/[0.07]"
                      >
                        <ScanSearch className="size-4" aria-hidden="true" />
                        Open assessment workspace
                      </button>
                    </div>
                  </div>
                </section>

                <section className="mt-5 grid gap-3 rounded-2xl border border-[var(--fx-line)] bg-[var(--fx-surface)] p-4 sm:grid-cols-2 sm:p-5 lg:grid-cols-4" aria-live="polite" aria-label="Local engine health">
                  <div className="sm:col-span-2 lg:col-span-1">
                    <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">Local engine</p>
                    <div className="mt-2"><StatusPill online={engineConnected} /></div>
                  </div>
                  <div>
                    <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">Authentication</p>
                    <p className="mt-2 text-xs text-slate-200">
                      {engineConnection.authenticated === true ? "Verified" : engineConnection.authenticated === false ? "Rejected" : "Not verified"}
                    </p>
                  </div>
                  <div>
                    <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">Engine version</p>
                    <p className="mt-2 text-xs text-slate-200">{engineConnection.version ?? "Unavailable"}</p>
                  </div>
                  <div className="sm:col-span-2 lg:col-span-4">
                    <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">Last successful health check</p>
                    <p className="mt-2 text-xs text-slate-300">
                      {engineConnection.lastSuccessfulCheck ? new Date(engineConnection.lastSuccessfulCheck).toLocaleString() : "None yet"}
                    </p>
                  </div>
                  {!engineConnected && (
                    <p role="status" className="rounded-xl border border-amber-200/10 bg-amber-200/[0.035] px-3 py-2 text-xs leading-5 text-amber-100/80 sm:col-span-2 lg:col-span-4">
                      {engineConnection.error}
                    </p>
                  )}
                </section>

                <section className="mt-7" aria-labelledby="operational-overview-heading">
                  <div className="mb-3 flex items-end justify-between gap-3">
                    <div>
                      <p className="text-[9px] font-semibold uppercase tracking-[0.2em] text-slate-500">Operational overview</p>
                      <h3 id="operational-overview-heading" className="mt-1 text-base font-semibold tracking-tight text-white">Workspace telemetry</h3>
                    </div>
                    <span className="text-[9px] uppercase tracking-[0.14em] text-slate-600">Live data unavailable</span>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                    {[
                      { label: "Assets monitored", icon: Server },
                      { label: "Open findings", icon: Shield },
                      { label: "Jobs this month", icon: Radio },
                      { label: "Coverage score", icon: Activity },
                    ].map((stat) => {
                      const Icon = stat.icon
                      return (
                        <article key={stat.label} className="rounded-2xl border border-[var(--fx-line)] bg-[var(--fx-surface)] p-4 sm:p-5">
                          <div className="flex items-center justify-between gap-3">
                            <p className="text-xs text-slate-400">{stat.label}</p>
                            <Icon className="size-4 text-slate-500" aria-hidden="true" />
                          </div>
                          <p className="mt-4 text-2xl font-semibold tracking-tight text-slate-300">—</p>
                          <p className="mt-1 text-[10px] text-slate-600">Awaiting connected telemetry</p>
                        </article>
                      )
                    })}
                  </div>
                </section>

                <section className="mt-8" aria-labelledby="organ-systems-heading">
                  <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
                    <div>
                      <p className="text-[9px] font-semibold uppercase tracking-[0.2em] text-[var(--fx-accent)]">System map</p>
                      <h3 id="organ-systems-heading" className="mt-1 text-base font-semibold tracking-tight text-white">Organ systems</h3>
                    </div>
                    <p className="max-w-md text-xs leading-5 text-slate-500">
                      The WHITE HACKER dashboard is server-gated. Other organ health feeds are not connected.
                    </p>
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                    {organPanels.map((organ) => {
                      const Icon = organ.icon
                      return (
                        <article
                          key={organ.name}
                          className={`rounded-2xl border p-4 ${
                            organ.active
                              ? "border-[var(--fx-accent)]/15 bg-[var(--fx-accent)]/[0.035]"
                              : "border-[var(--fx-line)] bg-[var(--fx-surface)]"
                          }`}
                        >
                          <div className="flex items-start justify-between gap-3">
                            <div className={`flex size-9 items-center justify-center rounded-xl border ${
                              organ.active
                                ? "border-[var(--fx-accent)]/15 bg-[var(--fx-accent)]/[0.07] text-[var(--fx-accent)]"
                                : "border-[var(--fx-line)] bg-white/[0.025] text-slate-500"
                            }`}>
                              <Icon className="size-4" aria-hidden="true" />
                            </div>
                            <span className={`mt-1 text-[8px] font-semibold uppercase tracking-[0.14em] ${
                              organ.active ? "text-[var(--fx-accent)]" : "text-slate-600"
                            }`}>
                              {organ.active ? "Protected" : "Not connected"}
                            </span>
                          </div>
                          <p className="mt-4 text-[9px] font-semibold tracking-[0.17em] text-slate-500">{organ.name}</p>
                          <h4 className="mt-1 text-sm font-medium text-slate-100">{organ.title}</h4>
                          <p className="mt-1 text-[10px] leading-4 text-slate-500">{organ.detail}</p>
                          {!organ.active && <p className="mt-3 border-t border-[var(--fx-line)] pt-2.5 text-[9px] text-slate-600">{organ.state}</p>}
                        </article>
                      )
                    })}
                  </div>
                </section>

                <section className="mt-8 grid gap-4 xl:grid-cols-[1.4fr_0.8fr]">
                  <div className="rounded-2xl border border-[var(--fx-line)] bg-[var(--fx-surface)] p-4 sm:p-5">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <p className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-500">Capability map</p>
                        <h3 className="mt-1 text-base font-semibold text-white">Security modules</h3>
                      </div>
                      <span className="rounded-full border border-[var(--fx-line)] px-2.5 py-1 text-[8px] uppercase tracking-[0.12em] text-slate-500">Integration pending</span>
                    </div>
                    <div className="mt-4 grid gap-2 sm:grid-cols-2">
                      {modules.map((module) => {
                        const Icon = module.icon
                        return (
                          <div key={module.name} className="flex min-w-0 items-center gap-3 rounded-xl border border-[var(--fx-line)] bg-white/[0.015] p-3">
                            <div className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-white/[0.035] text-slate-500">
                              <Icon className="size-4" aria-hidden="true" />
                            </div>
                            <div className="min-w-0">
                              <p className="truncate text-xs font-medium text-slate-300">{module.name}</p>
                              <p className="mt-0.5 truncate text-[10px] text-slate-600">{module.detail}</p>
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  </div>

                  <div className="rounded-2xl border border-[var(--fx-line)] bg-[var(--fx-surface)] p-4 sm:p-5">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <p className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-500">Activity feed</p>
                        <h3 className="mt-1 text-base font-semibold text-white">Operations log</h3>
                      </div>
                      <ScrollText className="mt-1 size-4 text-slate-600" aria-hidden="true" />
                    </div>
                    <div className="mt-5 rounded-xl border border-dashed border-[var(--fx-line)] px-4 py-5">
                      <p className="text-xs font-medium text-slate-400">No live activity feed is connected.</p>
                      <p className="mt-1 text-[10px] leading-4 text-slate-600">Events will appear here only after an authenticated source is integrated.</p>
                    </div>
                  </div>
                </section>
              </div>
            )}
          </section>

          <TerminalPanel entries={[]} connectionState="pending" />
        </div>
      </div>
    </main>
  )
}
