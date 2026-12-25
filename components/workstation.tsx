"use client"

import { useCallback, useEffect, useRef, useState } from "react"
import Image from "next/image"
import useSWR from "swr"
import {
  Activity as ActivityIcon,
  Bot,
  Cpu,
  Fingerprint,
  LayoutDashboard,
  LogOut,
  Menu,
  MonitorSmartphone,
  Network,
  Radar,
  ScrollText,
  Settings2,
  Shield,
  ShieldCheck,
  X,
} from "lucide-react"
import { swrFetcher } from "@/lib/client-api"
import {
  fetchShadowcoreDashboardStatus,
  startShadowcoreStatusPolling,
  type ShadowcoreDashboardStatus,
} from "@/lib/shadowcore-dashboard"
import { ShadowcoreStatusCard } from "@/components/shadowcore-status-card"
import { OverviewDashboard } from "@/components/overview-dashboard"
import { ShadowcoreWorkstation } from "@/components/shadowcore-workstation"
import { SecurityOperations } from "@/components/security-operations"
import { ReconnaissanceInvestigations } from "@/components/reconnaissance"
import { DeviceManagement } from "@/components/device-management"
import { OwnerDeviceControl } from "@/components/owner-device-control"
import { NetworkIntelligence } from "@/components/network-intelligence"
import { SentinelMonitor } from "@/components/sentinel-monitor"
import { MemoryIntelligence } from "@/components/memory-intelligence"
import { VoiceVision } from "@/components/voice-vision"
import { ProviderModels } from "@/components/provider-models"
import { Administration } from "@/components/administration"
import { SettingsIntegrations } from "@/components/settings-integrations"
import { ActivityAudit } from "@/components/activity-audit"

const logoUrl = "https://hebbkx1anhila5yf.public.blob.vercel-storage.com/IMG_7557-mfcafqXEYoqcW9xPLDI9yJ6QVCa4Vu.jpeg"

type SectionId =
  | "overview"
  | "owner"
  | "shadowcore"
  | "memory"
  | "voice"
  | "security"
  | "recon"
  | "network"
  | "devices"
  | "sentinel"
  | "providers"
  | "admin"
  | "settings"
  | "audit"

type NavItem = { id: SectionId; label: string; description: string; icon: typeof LayoutDashboard }

const navGroups: Array<{ label: string; items: NavItem[] }> = [
  {
    label: "Overview",
    items: [
      { id: "overview", label: "Overview dashboard", description: "Workstation status and organ topology", icon: LayoutDashboard },
      { id: "owner", label: "Owner & device control", description: "Owner recognition, ecosystem and approvals", icon: Fingerprint },
    ],
  },
  {
    label: "Intelligence",
    items: [
      { id: "shadowcore", label: "SHADOWCORE AI", description: "Signed BRAIN conversations", icon: Bot },
      { id: "memory", label: "Memory & intelligence", description: "Governed MIND learning", icon: Fingerprint },
      { id: "voice", label: "Voice & vision", description: "Interaction organs", icon: ActivityIcon },
    ],
  },
  {
    label: "Operations",
    items: [
      { id: "security", label: "Security operations", description: "Assessment, email and cryptography", icon: Shield },
      { id: "recon", label: "Reconnaissance", description: "Authorised OSINT investigations", icon: Radar },
      { id: "network", label: "Network intelligence", description: "Engine and bridge health", icon: Network },
      { id: "devices", label: "Device management", description: "Enrollment, pairing and revocation", icon: MonitorSmartphone },
      { id: "sentinel", label: "SENTINEL monitoring", description: "Defensive monitoring state", icon: ShieldCheck },
    ],
  },
  {
    label: "Platform",
    items: [
      { id: "providers", label: "Providers & models", description: "Readiness and routing", icon: Cpu },
      { id: "admin", label: "Administration", description: "Owner identity and sessions", icon: ShieldCheck },
      { id: "settings", label: "Settings & integrations", description: "SHADOWCORE connection portal", icon: Settings2 },
      { id: "audit", label: "Activity & audit", description: "Server-recorded history", icon: ScrollText },
    ],
  },
]

const allItems = navGroups.flatMap((group) => group.items)

function isSectionId(value: string): value is SectionId {
  return allItems.some((item) => item.id === value)
}

type EngineStatus = { status?: string; version?: string; detail?: string }

export function Workstation() {
  const [section, setSection] = useState<SectionId>("overview")
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [shadowcoreStatus, setShadowcoreStatus] = useState<ShadowcoreDashboardStatus>({ state: "loading" })
  const [signOutError, setSignOutError] = useState("")
  const mobileNavTriggerRef = useRef<HTMLButtonElement>(null)
  const mobileNavCloseRef = useRef<HTMLButtonElement>(null)

  const { data: engine, error: engineError } = useSWR<EngineStatus>("/api/engine/status", swrFetcher, { refreshInterval: 30_000 })
  // Revalidating this endpoint keeps the rolling owner session alive while the workstation stays open.
  const { data: session } = useSWR<{ authenticated: boolean; email?: string; expiresAt?: string; identityKind?: string; primaryAdministrator?: boolean }>("/api/admin/session", swrFetcher, { refreshInterval: 60 * 60 * 1000 })
  const engineConnected = engine?.status === "ready"

  useEffect(() => {
    const applyHash = () => {
      const hash = window.location.hash.replace(/^#/, "")
      if (isSectionId(hash)) setSection(hash)
    }
    applyHash()
    window.addEventListener("hashchange", applyHash)
    return () => window.removeEventListener("hashchange", applyHash)
  }, [])

  useEffect(() => startShadowcoreStatusPolling({
    load: (signal) => fetchShadowcoreDashboardStatus({ signal }),
    onStatus: setShadowcoreStatus,
  }), [])

  const navigate = useCallback((next: string) => {
    if (!isSectionId(next)) return
    setSection(next)
    window.history.replaceState(null, "", `#${next}`)
    setMobileNavOpen(false)
    requestAnimationFrame(() => document.getElementById("main-content")?.scrollTo({ top: 0 }))
  }, [])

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

  const activeItem = allItems.find((item) => item.id === section) ?? allItems[0]

  const page =
    section === "overview" ? <OverviewDashboard status={shadowcoreStatus} onNavigate={navigate} /> :
    section === "owner" ? <OwnerDeviceControl onNavigate={navigate} /> :
    section === "shadowcore" ? <ShadowcoreWorkstation status={shadowcoreStatus} /> :
    section === "memory" ? <MemoryIntelligence /> :
    section === "voice" ? <VoiceVision onNavigate={navigate} /> :
    section === "security" ? <SecurityOperations /> :
    section === "recon" ? <ReconnaissanceInvestigations /> :
    section === "network" ? <NetworkIntelligence /> :
    section === "devices" ? <DeviceManagement /> :
    section === "sentinel" ? <SentinelMonitor /> :
    section === "providers" ? <ProviderModels /> :
    section === "admin" ? <Administration /> :
    section === "settings" ? <SettingsIntegrations /> :
    <ActivityAudit />

  return (
    <div className="flex h-dvh overflow-hidden bg-background text-foreground">
      {mobileNavOpen ? (
        <button
          type="button"
          aria-label="Close navigation"
          onClick={closeMobileNavigation}
          className="fixed inset-0 z-30 bg-black/65 backdrop-blur-sm lg:hidden"
        />
      ) : null}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex h-dvh w-[min(86vw,18.5rem)] flex-col border-r border-line bg-surface px-4 py-4 transition-transform duration-200 lg:static lg:w-[17.5rem] lg:shrink-0 lg:translate-x-0 lg:visible ${
          mobileNavOpen ? "visible translate-x-0" : "invisible -translate-x-full"
        }`}
      >
        <div className="flex shrink-0 items-center justify-between px-1">
          <div className="flex items-center gap-3">
            <div className="relative size-10 overflow-hidden rounded-xl border border-line bg-background">
              <Image src={logoUrl} alt="FX1 White Hacker logo" width={40} height={40} unoptimized className="size-full object-cover object-top" />
            </div>
            <div className="min-w-0">
              <p className="text-sm font-semibold tracking-[0.16em] text-foreground">WHITE HACKER</p>
              <p className="text-[9px] font-semibold uppercase tracking-[0.2em] text-accent">FX1 · powered by SHADOWCORE</p>
            </div>
          </div>
          <button
            ref={mobileNavCloseRef}
            type="button"
            aria-label="Close navigation"
            onClick={closeMobileNavigation}
            className="rounded-lg p-2 text-muted transition hover:bg-accent/10 hover:text-foreground lg:hidden"
          >
            <X className="size-4" />
          </button>
        </div>

        <div className="mt-5 shrink-0 rounded-2xl border border-line bg-surface-raised/60 p-3">
          <div className="flex items-center justify-between gap-2">
            <p className="text-[9px] font-semibold uppercase tracking-[0.18em] text-muted">Local Python engine</p>
            <span className={`size-2 rounded-full ${engineConnected ? "bg-ok" : engineError ? "bg-danger" : "bg-warn"}`} aria-hidden="true" />
          </div>
          <p className="mt-1.5 text-xs font-medium text-foreground" aria-live="polite">
            {engineConnected ? `Connected · v${engine?.version ?? "?"}` : engine?.detail ?? (engineError ? "Unavailable" : "Checking…")}
          </p>
        </div>

        <ShadowcoreStatusCard status={shadowcoreStatus} />

        <nav className="fx-scroll mt-6 min-h-0 flex-1 overflow-y-auto overscroll-contain pr-1" aria-label="Primary navigation">
          {navGroups.map((group) => (
            <div key={group.label} className="mb-5 last:mb-0">
              <p className="mb-2 px-3 text-[9px] font-semibold uppercase tracking-[0.2em] text-muted/80">{group.label}</p>
              <div className="flex flex-col gap-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon
                  const active = section === item.id
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => navigate(item.id)}
                      aria-current={active ? "page" : undefined}
                      className={`group flex min-h-11 items-center gap-3 rounded-xl px-3 text-left transition-colors ${
                        active
                          ? "border border-accent/30 bg-accent/10 text-foreground"
                          : "border border-transparent text-muted hover:bg-surface-raised hover:text-foreground"
                      }`}
                    >
                      <Icon className={`size-4 shrink-0 ${active ? "text-accent" : "text-muted group-hover:text-accent-strong"}`} aria-hidden="true" />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[13px] font-medium">{item.label}</span>
                        <span className="block truncate text-[10px] text-muted/80">{item.description}</span>
                      </span>
                    </button>
                  )
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="mt-3 shrink-0 border-t border-line pt-3">
          <div className="flex items-center gap-3">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-full border border-accent/30 bg-accent/10 text-[10px] font-semibold tracking-wider text-accent-strong">FX</div>
            <div className="min-w-0">
              <p className="truncate text-xs font-medium text-foreground">{session?.email ?? "Owner"}</p>
              <p className="truncate text-[10px] text-muted">
                {session?.identityKind === "owner" ? "Owner · primary administrator" : "Sole administrator session"}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void signOut()}
              aria-label="Sign out"
              title="Sign out (also revokes this remembered device)"
              className="ml-auto rounded-lg p-2 text-muted transition hover:bg-accent/10 hover:text-foreground"
            >
              <LogOut className="size-4" />
            </button>
          </div>
          {signOutError ? <p role="alert" className="mt-2 text-[10px] leading-4 text-danger">{signOutError}</p> : null}
        </div>
      </aside>

      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <header className="z-10 flex min-h-16 shrink-0 items-center justify-between gap-3 border-b border-line bg-surface/80 px-4 backdrop-blur-xl sm:px-6 lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              ref={mobileNavTriggerRef}
              type="button"
              aria-label="Open navigation"
              aria-expanded={mobileNavOpen}
              onClick={openMobileNavigation}
              className="rounded-lg p-2 text-muted transition hover:bg-accent/10 hover:text-foreground lg:hidden"
            >
              <Menu className="size-5" />
            </button>
            <div className="min-w-0">
              <p className="hidden text-[9px] font-semibold uppercase tracking-[0.22em] text-accent sm:block">{activeItem.description}</p>
              <h1 className="truncate text-base font-semibold tracking-tight text-foreground sm:text-lg">{activeItem.label}</h1>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <span className="hidden items-center gap-2 rounded-full border border-line bg-surface-raised/60 px-3 py-1.5 text-[10px] text-muted sm:inline-flex">
              <span className="size-1.5 rounded-full bg-ok" aria-hidden="true" />
              OWNER · PRIMARY ADMIN
            </span>
          </div>
        </header>

        <main id="main-content" aria-label={activeItem.label} className="fx-scroll min-h-0 flex-1 overflow-y-auto overscroll-contain">
          <div className="mx-auto w-full max-w-[1600px] p-4 sm:p-6 lg:p-8">{page}</div>
        </main>
      </div>
    </div>
  )
}
