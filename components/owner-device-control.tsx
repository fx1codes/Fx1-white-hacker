"use client"

import { useState } from "react"
import useSWR from "swr"
import {
  KeyRound,
  Laptop,
  Lock,
  MonitorSmartphone,
  Network,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  TerminalSquare,
} from "lucide-react"
import { apiFetch, swrFetcher } from "@/lib/client-api"
import type { FreshAuthPurpose } from "@/lib/owner-fresh-auth-shared"
import { OWNER_REAUTH_HEADER_DISPLAY, useFreshAuthorization } from "@/components/fresh-authorization"
import {
  EmptyState,
  ErrorNote,
  KeyValue,
  Notice,
  Panel,
  StatTile,
  StatusBadge,
  formatDate,
  formatRelative,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
  type Tone,
} from "@/components/ui/primitives"

type AuthEventView = {
  id: number
  createdAt: string
  email: string | null
  action: string
  outcome: string
  detail: Record<string, unknown>
}

type AuditEventView = {
  id: number
  createdAt: string
  actor: string
  category: string
  action: string
  target: string | null
  outcome: string
  detail: Record<string, unknown>
}

type DeviceView = {
  id: string
  name: string
  platform: string
  platformDetail: string
  osVersion: string
  status: string
  permissionProfile: string
  connection: "online" | "offline"
  registeredAt: string
  pairedAt: string | null
  authorizedAt: string | null
  lastSeenAt: string | null
  revokedAt: string | null
  heartbeatCount: number
  companionVersion: string
  hasCredential: boolean
  credentialExpiresAt: string | null
  platformVerified: boolean
  keyStorage: string
  inspectionHeadline: string | null
  pairingExpiresAt: string | null
  ecosystemTargetId: string | null
}

type PendingApproval = {
  id: string
  name: string
  platform: string
  platformDetail: string
  status: string
  stage: string
  registeredAt: string
  pairedAt: string | null
  pairingExpiresAt: string | null
  platformVerified: boolean
  enrollmentMethod: string | null
  note: string | null
}

type EcosystemEntry = {
  targetId: string
  label: string
  platform: string
  platformDetails: string[]
  enrollmentMethod: string
  preparation: string
  registered: boolean
  deviceId: string | null
  deviceName: string | null
  state: string
  connection: string
  lastSeenAt: string | null
  permissionProfile: string | null
  platformVerified: boolean
  pendingOwnerApproval: boolean
  shadowcoreCapable: boolean
  note: string
}

type EcosystemTarget = {
  id: string
  label: string
  modelNote: string
  platform: string
  enrollment: { method: string; preparation: string; summary: string; steps: string[] }
  identityProof: string
  capabilities: string[]
  unsupportedCapabilities: string[]
  permissionScopes: string[]
  permissionProfiles: { monitor: boolean; standard: boolean; note: string }
  revocation: string
  connectionStatusModel: string
  limitations: string[]
  externalDependencies: string[]
  research?: {
    summary: string
    supporting: string[]
    verifiedOnPhysicalDevice: boolean
    investigatedAt: string
    enabledInWhiteHacker: boolean
  }
}

type ChainStepView = { id: string; label: string; state: string; detail: string }

type OwnerControl = {
  checkedAt: string
  owner: {
    recognized: boolean
    state: string
    role: string
    administrator: boolean
    primaryAdministrator: boolean
    ownerEmail: string | null
    accountId: string | null
    accountSource: string
    session: { reference: string; expiresAt: string; expiresInSeconds: number; rememberedDevice: boolean } | null
    privileges: string[]
    detail: string
    proofChain: string[]
    freshAuthorization: {
      ttlSeconds: number
      requiredFor: Array<{ operation: string; purpose: string }>
      purposes: Array<{ purpose: string; label: string; description: string }>
      note: string
    }
  }
  principals: Array<{ kind: string; label: string; administrator: boolean; primaryAdministrator: boolean; ownerAccess: boolean; description: string }>
  ownerMapping: { ownerEmail: string | null; accountId: string | null; accountSource: string; deviceId: string | null; deviceConfigured: boolean }
  lastSuccessfulAuthentication: AuthEventView | null
  lastFreshAuthorization: AuthEventView | null
  storeAvailable: boolean
  devices: DeviceView[]
  pendingApprovals: PendingApproval[]
  ecosystem: {
    entries: EcosystemEntry[]
    summary: { targets: number; registered: number; authorized: number; online: number; pendingApproval: number }
    targets: EcosystemTarget[]
  }
  restrictedCommands: { scope: string; probes: Array<{ id: string; label: string; description: string; readOnly: boolean }>; statement: string }
  shadowcore: {
    status: { state: string; checkedAt?: string }
    configuration: { origin: boolean; keyId: boolean; privateKey: boolean; originHost: string | null }
    revocations: { total: number; pending: number; delivered: number; failed: number; lastError: string | null }
    lastProbe: { id: number; createdAt: string; state: string } | null
  }
  authorizationChain: {
    steps: Array<{ id: string; label: string }>
    capabilities: Array<{ id: string; label: string; description: string; scope: string }>
  }
  audit: AuditEventView[]
  authEvents: AuthEventView[]
}

type CapabilityResult = {
  deviceId: string
  deviceName: string
  ok: boolean
  error: string | null
  reauthRequired: boolean
  chain: ChainStepView[]
  result: Record<string, unknown> | null
}

const shadowcoreTone: Record<string, Tone> = {
  verified: "ok",
  stale: "warn",
  not_configured: "neutral",
  authentication_failed: "danger",
  service_unavailable: "warn",
  error: "danger",
  loading: "neutral",
}

const shadowcoreLabel: Record<string, string> = {
  verified: "Verified",
  stale: "Stale",
  not_configured: "Not configured",
  authentication_failed: "Authentication failed",
  service_unavailable: "Unavailable",
  error: "Status error",
  loading: "Checking",
}

const deviceStateMeta: Record<string, { label: string; tone: Tone }> = {
  not_registered: { label: "Not registered", tone: "neutral" },
  awaiting_pairing: { label: "Awaiting pairing", tone: "warn" },
  paired: { label: "Paired · awaiting approval", tone: "accent" },
  authorized: { label: "Authorized", tone: "ok" },
  revoked: { label: "Revoked", tone: "danger" },
}

const preparationMeta: Record<string, { label: string; tone: Tone }> = {
  companion_ready: { label: "Companion ready", tone: "ok" },
  agent_contract_ready: { label: "Agent contract ready", tone: "accent" },
  capability_profile_only: { label: "Capability profile only", tone: "warn" },
}

const ownerStateMeta: Record<string, { label: string; tone: Tone }> = {
  recognized: { label: "Recognized", tone: "ok" },
  not_authenticated: { label: "No verified session", tone: "danger" },
  unconfigured: { label: "Owner not configured", tone: "warn" },
  not_owner: { label: "Not the owner account", tone: "danger" },
  session_expired: { label: "Session expired", tone: "warn" },
}

const profileLabel: Record<string, string> = {
  none: "No permissions",
  monitor: "Monitor · status only",
  standard: "Standard · approved diagnostics",
}

const stepTone: Record<string, Tone> = {
  passed: "ok",
  failed: "danger",
  pending: "warn",
  skipped: "neutral",
}

function permissionProfilesFor(device: DeviceView): Array<"monitor" | "standard"> {
  const supportsStandard = device.platform === "android" || device.platform === "windows" || device.platform === "linux" ||
    (device.platform === "apple" && (device.platformDetail === "iPhone" || device.platformDetail === "iPad"))
  return supportsStandard ? ["monitor", "standard"] : ["monitor"]
}

function EcosystemCard({ entry, target }: { entry: EcosystemEntry; target: EcosystemTarget | undefined }) {
  const state = deviceStateMeta[entry.state] ?? { label: entry.state, tone: "neutral" as Tone }
  const preparation = preparationMeta[entry.preparation] ?? { label: entry.preparation, tone: "neutral" as Tone }
  return (
    <article className="flex flex-col rounded-2xl border border-line bg-surface-raised/50 p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <span className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-xl border border-line bg-surface text-accent">
            {entry.targetId === "windows_laptop" ? (
              <Laptop className="size-4" aria-hidden="true" />
            ) : entry.targetId === "kali_wsl2" ? (
              <TerminalSquare className="size-4" aria-hidden="true" />
            ) : entry.targetId === "samsung_ue37d6500" ? (
              <Network className="size-4" aria-hidden="true" />
            ) : (
              <MonitorSmartphone className="size-4" aria-hidden="true" />
            )}
          </span>
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-foreground">{entry.label}</h3>
            <p className="mt-0.5 text-[11px] leading-5 text-muted">{target?.modelNote ?? entry.platformDetails.join(", ")}</p>
          </div>
        </div>
        <StatusBadge tone={state.tone}>{state.label}</StatusBadge>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <StatusBadge tone={preparation.tone}>{preparation.label}</StatusBadge>
        {entry.registered ? (
          <StatusBadge tone={entry.connection === "online" ? "ok" : "neutral"}>
            {entry.connection === "online" ? "Online" : entry.connection === "offline" ? "Offline" : "Connection unknown"}
          </StatusBadge>
        ) : null}
        {entry.pendingOwnerApproval ? <StatusBadge tone="warn">Owner approval pending</StatusBadge> : null}
        {entry.shadowcoreCapable ? <StatusBadge tone="accent">SHADOWCORE capable</StatusBadge> : null}
      </div>

      <dl className="mt-3 grid gap-2 text-xs sm:grid-cols-2">
        <KeyValue label="Registered record">{entry.registered ? entry.deviceName : "None"}</KeyValue>
        <KeyValue label="Permission profile">{entry.permissionProfile ? profileLabel[entry.permissionProfile] ?? entry.permissionProfile : "—"}</KeyValue>
        <KeyValue label="Last seen">{entry.lastSeenAt ? formatRelative(entry.lastSeenAt) : "Never reported"}</KeyValue>
        <KeyValue label="Platform verified">{entry.platformVerified ? "Yes · from runtime report" : "Not verified"}</KeyValue>
      </dl>
      <p className="mt-3 text-[11px] leading-5 text-muted">{entry.note}</p>

      <details className="group mt-3 border-t border-line pt-3 text-[11px] leading-5">
        <summary className="cursor-pointer select-none font-medium text-accent-strong outline-none marker:text-muted">
          Enrollment, capabilities and limits
        </summary>
        <div className="mt-3 flex flex-col gap-3 text-muted">
          <p><span className="font-medium text-foreground">Enrollment:</span> {target?.enrollment.summary ?? entry.enrollmentMethod}</p>
          <p><span className="font-medium text-foreground">Identity proof:</span> {target?.identityProof}</p>
          {target && target.enrollment.steps.length > 0 ? (
            <div>
              <p className="font-medium text-foreground">Steps</p>
              <ol className="mt-1 list-decimal space-y-1 pl-4">
                {target.enrollment.steps.map((step) => <li key={step}>{step}</li>)}
              </ol>
            </div>
          ) : null}
          {target ? (
            <>
              <div>
                <p className="font-medium text-foreground">Prepared capabilities</p>
                <ul className="mt-1 list-disc space-y-0.5 pl-4">
                  {target.capabilities.map((item) => <li key={item}>{item}</li>)}
                </ul>
              </div>
              <div>
                <p className="font-medium text-foreground">Not supported</p>
                <ul className="mt-1 list-disc space-y-0.5 pl-4">
                  {target.unsupportedCapabilities.map((item) => <li key={item}>{item}</li>)}
                </ul>
              </div>
              <p><span className="font-medium text-foreground">Permission scopes:</span> {target.permissionScopes.join(", ")}</p>
              <p><span className="font-medium text-foreground">Profiles:</span> {target.permissionProfiles.note}</p>
              <p><span className="font-medium text-foreground">Revocation:</span> {target.revocation}</p>
              <p><span className="font-medium text-foreground">Connection status:</span> {target.connectionStatusModel}</p>
              {target.limitations.length > 0 ? (
                <div>
                  <p className="font-medium text-foreground">Limitations</p>
                  <ul className="mt-1 list-disc space-y-0.5 pl-4">
                    {target.limitations.map((item) => <li key={item}>{item}</li>)}
                  </ul>
                </div>
              ) : null}
              {target.externalDependencies.length > 0 ? (
                <div>
                  <p className="font-medium text-foreground">External dependencies</p>
                  <ul className="mt-1 list-disc space-y-0.5 pl-4">
                    {target.externalDependencies.map((item) => <li key={item}>{item}</li>)}
                  </ul>
                </div>
              ) : null}
              {target.research ? (
                <div className="rounded-xl border border-warn/30 bg-warn/[0.06] p-3">
                  <p className="font-medium text-foreground">TV capability research · {target.research.investigatedAt}</p>
                  <p className="mt-1">{target.research.summary}</p>
                  <p className="mt-1">
                    Physical unit verified: <span className="font-medium text-foreground">{target.research.verifiedOnPhysicalDevice ? "Yes" : "No"}</span> ·
                    Enabled in WHITE HACKER: <span className="font-medium text-foreground">{target.research.enabledInWhiteHacker ? "Yes" : "No"}</span>
                  </p>
                  <ul className="mt-1 list-disc space-y-0.5 pl-4">
                    {target.research.supporting.map((item) => <li key={item}>{item}</li>)}
                  </ul>
                </div>
              ) : null}
            </>
          ) : null}
        </div>
      </details>
    </article>
  )
}

export function OwnerDeviceControl({ onNavigate }: { onNavigate?: (section: string) => void }) {
  const { data, error, isLoading, mutate } = useSWR<OwnerControl>("/api/owner/control", swrFetcher, { refreshInterval: 30_000 })
  const { requireFreshAuth, dialog: freshAuthDialog } = useFreshAuthorization()
  const [busyId, setBusyId] = useState<string | null>(null)
  const [actionError, setActionError] = useState("")
  const [actionNotice, setActionNotice] = useState("")
  const [capabilityDraft, setCapabilityDraft] = useState<{ deviceId: string; capability: "brain:query" | "learning:read"; query: string } | null>(null)
  const [capabilityResult, setCapabilityResult] = useState<CapabilityResult | null>(null)
  const [capabilityBusy, setCapabilityBusy] = useState(false)
  const [capabilityError, setCapabilityError] = useState("")

  const targetsById = new Map((data?.ecosystem.targets ?? []).map((target) => [target.id, target]))
  const ownerState = ownerStateMeta[data?.owner.state ?? ""] ?? { label: data?.owner.state ?? "Loading", tone: "neutral" as Tone }
  const shadowState = data?.shadowcore.status.state ?? "loading"

  async function authorizeDevice(device: DeviceView, profile: "monitor" | "standard") {
    setActionError("")
    setActionNotice("")
    if (!window.confirm(`Authorize ${device.name} with the ${profile} profile? This requires fresh owner authorization.`)) return
    const grant = await requireFreshAuth("device:authorize")
    if (!grant) return
    setBusyId(device.id)
    try {
      await apiFetch(`/api/devices/${device.id}`, {
        method: "PATCH",
        headers: { [OWNER_REAUTH_HEADER_DISPLAY]: grant },
        body: JSON.stringify({ action: "authorize", permissionProfile: profile }),
      })
      setActionNotice(`${device.name} authorized with the ${profile} profile.`)
      await mutate()
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : "Device authorization failed.")
    } finally {
      setBusyId(null)
    }
  }

  async function revokeDevice(device: DeviceView) {
    setActionError("")
    setActionNotice("")
    if (!window.confirm(`Revoke ${device.name}? Its credential is cleared and pending actions are cancelled immediately.`)) return
    const grant = await requireFreshAuth("device:revoke")
    if (!grant) return
    setBusyId(device.id)
    try {
      await apiFetch(`/api/devices/${device.id}`, {
        method: "PATCH",
        headers: { [OWNER_REAUTH_HEADER_DISPLAY]: grant },
        body: JSON.stringify({ action: "revoke" }),
      })
      setActionNotice(`${device.name} revoked and its SHADOWCORE revocation queued.`)
      await mutate()
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : "Device revocation failed.")
    } finally {
      setBusyId(null)
    }
  }

  async function submitCapability(device: DeviceView) {
    if (!capabilityDraft || capabilityDraft.deviceId !== device.id) return
    setCapabilityError("")
    setCapabilityResult(null)
    const purpose: FreshAuthPurpose = "device:capability_request"
    const grant = await requireFreshAuth(purpose)
    if (!grant) return
    setCapabilityBusy(true)
    try {
      const response = await fetch(`/api/devices/${device.id}/capabilities`, {
        method: "POST",
        cache: "no-store",
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          [OWNER_REAUTH_HEADER_DISPLAY]: grant,
        },
        body: JSON.stringify({
          capability: capabilityDraft.capability,
          ...(capabilityDraft.capability === "brain:query" ? { query: capabilityDraft.query } : {}),
        }),
      })
      const payload: unknown = await response.json().catch(() => null)
      const record = payload && typeof payload === "object" ? payload as Record<string, unknown> : {}
      const chain = Array.isArray(record.chain) ? record.chain as ChainStepView[] : []
      if (!response.ok || record.ok !== true) {
        const message = typeof record.error === "string" ? record.error : `Capability request failed (HTTP ${response.status}).`
        setCapabilityResult({
          deviceId: device.id,
          deviceName: device.name,
          ok: false,
          error: message,
          reauthRequired: record.reauthRequired === true,
          chain,
          result: null,
        })
        return
      }
      setCapabilityResult({
        deviceId: device.id,
        deviceName: device.name,
        ok: true,
        error: null,
        reauthRequired: false,
        chain,
        result: record.result && typeof record.result === "object" ? record.result as Record<string, unknown> : null,
      })
      setCapabilityDraft(null)
    } catch (caught) {
      setCapabilityError(caught instanceof Error ? caught.message : "Capability request failed.")
    } finally {
      setCapabilityBusy(false)
    }
  }

  if (isLoading) return <p className="text-sm text-muted">Loading owner and device control…</p>
  if (error || !data) {
    return <ErrorNote>Owner control data is unavailable: {error instanceof Error ? error.message : "unknown error"}</ErrorNote>
  }

  const { owner, ecosystem, shadowcore, restrictedCommands, authorizationChain } = data

  return (
    <div className="flex flex-col gap-5">
      <section className="relative overflow-hidden rounded-3xl border border-line bg-surface px-5 py-6 sm:px-7">
        <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent/70 to-transparent" aria-hidden="true" />
        <div className="flex flex-wrap items-start justify-between gap-6">
          <div className="min-w-0 max-w-2xl">
            <p className="text-[10px] font-semibold uppercase tracking-[0.24em] text-accent">FX1 owner recognition · primary administrator</p>
            <h2 className="mt-2 break-words text-2xl font-semibold tracking-[-0.02em] text-foreground sm:text-3xl">
              {owner.recognized ? owner.ownerEmail : "Owner identity not recognized"}
            </h2>
            <p className="mt-2 text-sm leading-6 text-muted">{owner.detail}</p>
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <StatusBadge tone={ownerState.tone}>{ownerState.label}</StatusBadge>
              <StatusBadge tone="accent">Owner · Primary administrator</StatusBadge>
              <StatusBadge tone={owner.session?.rememberedDevice ? "ok" : "neutral"}>
                {owner.session?.rememberedDevice ? "Remembered device session" : "Session without remembered device"}
              </StatusBadge>
            </div>
          </div>
          <div className="w-full max-w-sm rounded-2xl border border-line bg-surface-raised/50 p-4">
            <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">Identity proof chain</p>
            <ul className="mt-3 flex flex-col gap-2">
              {owner.proofChain.map((item) => (
                <li key={item} className="flex items-start gap-2 text-[11px] leading-5 text-muted">
                  <ShieldCheck className="mt-0.5 size-3.5 shrink-0 text-ok" aria-hidden="true" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>

        <dl className="mt-6 grid gap-4 border-t border-line pt-5 sm:grid-cols-2 lg:grid-cols-3">
          <KeyValue label="Session reference"><span className="font-mono text-xs">{owner.session?.reference ?? "—"}</span></KeyValue>
          <KeyValue label="Session expires">
            {owner.session ? `${formatDate(owner.session.expiresAt)} (${formatRelative(owner.session.expiresAt)})` : "—"}
          </KeyValue>
          <KeyValue label="Last successful authentication">{data.lastSuccessfulAuthentication ? formatDate(data.lastSuccessfulAuthentication.createdAt) : "Not recorded"}</KeyValue>
          <KeyValue label="Persistent account identity">
            <span className="font-mono text-[11px]">{owner.accountId ? `${owner.accountId.slice(0, 18)}…${owner.accountId.slice(-6)}` : "—"}</span>
          </KeyValue>
          <KeyValue label="Account mapping source">{owner.accountSource === "configured" ? "Pinned FX1_ACCOUNT_ID" : owner.accountSource === "derived" ? "Derived from configured owner" : "Unavailable"}</KeyValue>
          <KeyValue label="Last fresh authorization">{data.lastFreshAuthorization ? formatDate(data.lastFreshAuthorization.createdAt) : "None yet in this store"}</KeyValue>
        </dl>
      </section>

      {actionError ? <ErrorNote>{actionError}</ErrorNote> : null}
      {actionNotice ? <Notice tone="ok">{actionNotice}</Notice> : null}
      {!data.storeAvailable ? <ErrorNote>Device registry is temporarily unavailable; owner recognition is shown from the verified session only.</ErrorNote> : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <StatTile label="Owner authorization" value={ownerState.label} tone={ownerState.tone} hint="Server-derived from the verified session" />
        <StatTile label="Devices authorized" value={`${data.devices.filter((device) => device.status === "authorized").length}/${data.devices.length}`} hint={`${data.devices.filter((device) => device.connection === "online" && device.status === "authorized").length} online now`} />
        <StatTile label="Pending approvals" value={data.pendingApprovals.length} tone={data.pendingApprovals.length > 0 ? "warn" : "neutral"} hint="Awaiting enrollment or owner authorization" />
        <StatTile label="SHADOWCORE link" value={shadowcoreLabel[shadowState] ?? shadowState} tone={shadowcoreTone[shadowState] ?? "neutral"} hint={shadowcore.configuration.originHost ? `Origin ${shadowcore.configuration.originHost}` : "No origin configured"} />
        <StatTile label="Ecosystem targets" value={`${ecosystem.summary.registered}/${ecosystem.summary.targets}`} hint={`${ecosystem.summary.authorized} authorized · ${ecosystem.summary.pendingApproval} awaiting approval`} />
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Panel title="Identity separation" description="WHITE HACKER recognises one human identity. Guests, ordinary users and devices never inherit owner or administrator rights.">
          <ul className="flex flex-col gap-2">
            {data.principals.map((principal) => (
              <li key={principal.kind} className="rounded-xl border border-line bg-surface-raised/50 px-3 py-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-semibold text-foreground">{principal.label}</p>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {principal.primaryAdministrator ? <StatusBadge tone="accent">Primary administrator</StatusBadge> : null}
                    <StatusBadge tone={principal.ownerAccess ? "ok" : "neutral"}>{principal.ownerAccess ? "Owner access" : "No owner access"}</StatusBadge>
                  </div>
                </div>
                <p className="mt-1 text-[11px] leading-5 text-muted">{principal.description}</p>
                {principal.kind === "device" ? (
                  <p className="mt-1 text-[11px] leading-5 text-muted">
                    {data.devices.length === 0
                      ? "No device identities are enrolled yet."
                      : `${data.devices.length} device record(s) exist; each one is scoped by its own key and never receives administrator status.`}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        </Panel>

        <Panel
          title="Fresh authorization for sensitive operations"
          description="The owner password is required again for each named operation below. Grants last five minutes and are bound to this session and operation only."
        >
          <div className="flex items-start gap-3 rounded-xl border border-accent/25 bg-accent/[0.06] px-3 py-2.5 text-xs leading-5">
            <KeyRound className="mt-0.5 size-4 shrink-0 text-accent-strong" aria-hidden="true" />
            <span className="text-muted">{owner.freshAuthorization.note}</span>
          </div>
          <ul className="mt-3 flex flex-col gap-1.5">
            {owner.freshAuthorization.requiredFor.map((item) => (
              <li key={item.purpose + item.operation} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line px-3 py-1.5 text-[11px]">
                <span className="font-mono text-foreground">{item.operation}</span>
                <span className="text-muted">{item.purpose}</span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <Panel
        title="Device ecosystem readiness"
        description="The five target devices. Readiness is derived only from real registered records; targets without a record stay not registered with no device ID or connection claimed."
        actions={<span className="text-[11px] text-muted">{ecosystem.summary.online} online · {ecosystem.summary.authorized} authorized</span>}
      >
        <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
          {ecosystem.entries.map((entry) => (
            <EcosystemCard key={entry.targetId} entry={entry} target={targetsById.get(entry.targetId)} />
          ))}
        </div>
      </Panel>

      <div className="grid gap-5 2xl:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]">
        <div className="flex flex-col gap-5">
          <Panel
            title="Pending enrollment approvals"
            description="Devices waiting for enrollment or for the owner to approve a permission profile."
            actions={onNavigate ? (
              <button type="button" onClick={() => onNavigate("devices")} className="text-xs text-accent hover:text-accent-strong">
                Open device management
              </button>
            ) : null}
          >
            {data.pendingApprovals.length === 0 ? (
              <p className="text-xs text-muted">No device is awaiting enrollment or approval.</p>
            ) : (
              <ul className="flex flex-col gap-2">
                {data.pendingApprovals.map((approval) => {
                  const device = data.devices.find((item) => item.id === approval.id)
                  const busy = busyId === approval.id
                  return (
                    <li key={approval.id} className="rounded-xl border border-line bg-surface-raised/50 p-3">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0">
                          <p className="text-xs font-semibold text-foreground">{approval.name}</p>
                          <p className="mt-0.5 text-[11px] text-muted">{approval.platformDetail} · registered {formatRelative(approval.registeredAt)}</p>
                        </div>
                        <StatusBadge tone={approval.stage === "paired_awaiting_owner_authorization" ? "accent" : "warn"}>
                          {approval.stage === "paired_awaiting_owner_authorization" ? "Paired · awaiting owner authorization" : "Awaiting device enrollment"}
                        </StatusBadge>
                      </div>
                      {approval.note ? <p className="mt-1 text-[11px] leading-5 text-muted">{approval.note}</p> : null}
                      {device && device.status === "paired" ? (
                        <div className="mt-2 flex flex-wrap gap-2">
                          {permissionProfilesFor(device).map((profile) => (
                            <button
                              key={profile}
                              type="button"
                              disabled={busy}
                              onClick={() => void authorizeDevice(device, profile)}
                              className={profile === "standard" ? primaryButtonClass : secondaryButtonClass}
                            >
                              <ShieldCheck className="size-4" /> Authorize · {profile}
                            </button>
                          ))}
                        </div>
                      ) : (
                        <p className="mt-2 text-[11px] leading-5 text-muted">
                          {approval.stage === "awaiting_device_enrollment" && approval.enrollmentMethod === "none_available"
                            ? "No device-side enrollment path exists for this device type."
                            : "Waiting for the device to redeem its one-time pairing code."}
                        </p>
                      )}
                    </li>
                  )
                })}
              </ul>
            )}
          </Panel>

          <Panel title="Enrolled devices" description="Owner-scoped registry with connection state, permissions and revocation controls.">
            {data.devices.length === 0 ? (
              <EmptyState title="No devices registered">
                Register the Windows laptop, Kali/WSL2 environment, iPhone, itel Android phone or Samsung TV in Device management to begin enrollment.
              </EmptyState>
            ) : (
              <ul className="flex flex-col gap-3">
                {data.devices.map((device) => {
                  const busy = busyId === device.id
                  const state = deviceStateMeta[device.status] ?? { label: device.status, tone: "neutral" as Tone }
                  const draft = capabilityDraft?.deviceId === device.id ? capabilityDraft : null
                  const capable = device.status === "authorized" && device.permissionProfile === "standard"
                  return (
                    <li key={device.id} className="rounded-2xl border border-line bg-surface-raised/50 p-4">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="flex flex-wrap items-center gap-2 text-sm font-semibold text-foreground">
                            {device.name}
                            <StatusBadge tone={state.tone}>{state.label}</StatusBadge>
                            {device.status === "authorized" ? (
                              <StatusBadge tone={device.connection === "online" ? "ok" : "neutral"}>{device.connection === "online" ? "Online" : "Offline"}</StatusBadge>
                            ) : null}
                          </p>
                          <p className="mt-1 text-[11px] leading-5 text-muted">
                            {device.platformDetail} · {device.inspectionHeadline ?? device.osVersion} · {device.platformVerified ? "Platform verified" : "Platform not verified"}
                          </p>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {device.status === "revoked" ? (
                            <span className="text-[11px] text-muted">Revoked {formatRelative(device.revokedAt)}</span>
                          ) : (
                            <button type="button" disabled={busy} onClick={() => void revokeDevice(device)} className={`${secondaryButtonClass} text-danger`}>
                              <ShieldX className="size-4" /> Revoke
                            </button>
                          )}
                        </div>
                      </div>

                      <dl className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                        <KeyValue label="Permission profile">{profileLabel[device.permissionProfile] ?? device.permissionProfile}</KeyValue>
                        <KeyValue label="Last seen">{device.lastSeenAt ? formatRelative(device.lastSeenAt) : "Never"}</KeyValue>
                        <KeyValue label="Heartbeats">{device.heartbeatCount > 0 ? `${device.heartbeatCount} · v${device.companionVersion || "?"}` : "None"}</KeyValue>
                        <KeyValue label="Credential">{device.hasCredential ? `Expires ${formatDate(device.credentialExpiresAt)}` : "Not issued"}</KeyValue>
                      </dl>

                      {capable ? (
                        <div className="mt-3 border-t border-line pt-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">SHADOWCORE capability</p>
                            <button
                              type="button"
                              disabled={capabilityBusy}
                              onClick={() => {
                                setCapabilityError("")
                                setCapabilityDraft(draft
                                  ? null
                                  : { deviceId: device.id, capability: "brain:query", query: "" })
                              }}
                              className={secondaryButtonClass}
                            >
                              <Lock className="size-4" /> {draft ? "Close request" : "Request capability"}
                            </button>
                          </div>
                          {draft ? (
                            <div className="mt-3 flex flex-col gap-2 rounded-xl border border-accent/25 bg-accent/[0.05] p-3">
                              <label className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted" htmlFor={`capability-${device.id}`}>
                                Capability
                              </label>
                              <select
                                id={`capability-${device.id}`}
                                value={draft.capability}
                                onChange={(event) => setCapabilityDraft({ ...draft, capability: event.target.value as "brain:query" | "learning:read" })}
                                className={`${inputClass} py-2 text-xs`}
                              >
                                {authorizationChain.capabilities.map((capability) => (
                                  <option key={capability.id} value={capability.id}>{capability.label} ({capability.scope})</option>
                                ))}
                              </select>
                              {draft.capability === "brain:query" ? (
                                <>
                                  <label className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted" htmlFor={`query-${device.id}`}>
                                    Query for BRAIN (1–2000 characters)
                                  </label>
                                  <textarea
                                    id={`query-${device.id}`}
                                    rows={2}
                                    maxLength={2000}
                                    value={draft.query}
                                    onChange={(event) => setCapabilityDraft({ ...draft, query: event.target.value })}
                                    className={inputClass}
                                    placeholder="Ask SHADOWCORE BRAIN on behalf of this authorized device"
                                  />
                                </>
                              ) : null}
                              <div className="flex flex-wrap items-center gap-2">
                                <button
                                  type="button"
                                  disabled={capabilityBusy || (draft.capability === "brain:query" && draft.query.trim().length === 0)}
                                  onClick={() => void submitCapability(device)}
                                  className={primaryButtonClass}
                                >
                                  {capabilityBusy ? "Running authorization chain…" : "Authorize and run"}
                                </button>
                                <span className="text-[11px] leading-5 text-muted">Requires fresh owner authorization. The device and session are rechecked after the operation.</span>
                              </div>
                            </div>
                          ) : null}
                        </div>
                      ) : null}
                    </li>
                  )
                })}
              </ul>
            )}
          </Panel>

          {capabilityError ? <ErrorNote>{capabilityError}</ErrorNote> : null}
          {capabilityResult ? (
            <Panel
              title="Latest capability request"
              description="The seven-step authorization chain result. Authorization is rechecked after the SHADOWCORE operation."
              actions={
                <button type="button" onClick={() => setCapabilityResult(null)} className="text-xs text-accent hover:text-accent-strong">Dismiss</button>
              }
            >
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge tone={capabilityResult.ok ? "ok" : "danger"}>{capabilityResult.ok ? "Completed" : "Not authorized"}</StatusBadge>
                <span className="text-xs text-muted">{capabilityResult.deviceName}</span>
                {capabilityResult.reauthRequired ? <StatusBadge tone="warn">Fresh authorization required</StatusBadge> : null}
              </div>
              {capabilityResult.error ? <div className="mt-2"><ErrorNote>{capabilityResult.error}</ErrorNote></div> : null}
              <ol className="mt-3 flex flex-col gap-2">
                {capabilityResult.chain.map((step, index) => (
                  <li key={step.id} className="flex items-start gap-3 rounded-xl border border-line bg-surface-raised/50 px-3 py-2">
                    <span className="mt-0.5 font-mono text-[10px] text-muted">{String(index + 1).padStart(2, "0")}</span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="text-xs font-medium text-foreground">{step.label}</p>
                        <StatusBadge tone={stepTone[step.state] ?? "neutral"}>{step.state}</StatusBadge>
                      </div>
                      <p className="mt-1 text-[11px] leading-5 text-muted">{step.detail}</p>
                    </div>
                  </li>
                ))}
              </ol>
              {capabilityResult.result ? (
                <div className="mt-3 rounded-xl border border-line bg-background p-3 text-xs leading-5">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">Result</p>
                  {typeof capabilityResult.result.content === "string" ? (
                    <p className="mt-1 whitespace-pre-wrap break-words text-foreground">{capabilityResult.result.content}</p>
                  ) : (
                    <pre className="fx-scroll mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] text-muted">{JSON.stringify(capabilityResult.result, null, 2)}</pre>
                  )}
                </div>
              ) : null}
            </Panel>
          ) : null}
        </div>

        <div className="flex flex-col gap-5">
          <Panel title="SHADOWCORE connection health" description="Signed service channel and revocation queue state.">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone={shadowcoreTone[shadowState] ?? "neutral"}>{shadowcoreLabel[shadowState] ?? shadowState}</StatusBadge>
              {shadowcore.status.checkedAt ? <span className="text-[11px] text-muted">Last status {formatRelative(shadowcore.status.checkedAt)}</span> : null}
            </div>
            <dl className="mt-4 grid gap-3 sm:grid-cols-2">
              <KeyValue label="Origin">{shadowcore.configuration.origin ? shadowcore.configuration.originHost ?? "Configured" : "Not configured"}</KeyValue>
              <KeyValue label="Service key ID">{shadowcore.configuration.keyId ? "Configured" : "Not configured"}</KeyValue>
              <KeyValue label="Signing key">{shadowcore.configuration.privateKey ? "Loaded server-side" : "Not configured"}</KeyValue>
              <KeyValue label="Owner account mapping">{data.ownerMapping.accountId ? `${data.ownerMapping.accountSource} · ${data.ownerMapping.accountId.slice(0, 14)}…` : "Unavailable"}</KeyValue>
              <KeyValue label="FX1 device credential">{data.ownerMapping.deviceConfigured ? "Configured" : "Not configured"}</KeyValue>
              <KeyValue label="Last probe">{shadowcore.lastProbe ? `${formatRelative(shadowcore.lastProbe.createdAt)} · ${shadowcore.lastProbe.state}` : "No probe recorded"}</KeyValue>
            </dl>
            <ul className="mt-4 flex flex-col gap-1.5 text-[11px]">
              <li className="flex items-center justify-between gap-2 rounded-lg border border-line px-3 py-1.5">
                <span className="text-muted">Revocation queue</span>
                <span className="font-mono text-foreground">{shadowcore.revocations.pending} pending · {shadowcore.revocations.delivered} delivered · {shadowcore.revocations.failed} failed</span>
              </li>
              {shadowcore.revocations.lastError ? (
                <li className="flex items-center justify-between gap-2 rounded-lg border border-warn/25 px-3 py-1.5">
                  <span className="text-muted">Last revocation error</span>
                  <span className="font-mono text-warn">{shadowcore.revocations.lastError}</span>
                </li>
              ) : null}
            </ul>
            <p className="mt-3 text-[11px] leading-5 text-muted">
              SHADOWCORE remains the authorisation authority. WHITE HACKER never reports the channel as verified from local configuration; only a real signed response counts.
            </p>
          </Panel>

          <Panel title="Device authorization chain" description="Every SHADOWCORE capability request for a device follows this sequence. HEART is verified before the device permission is confirmed and both the session and device are rechecked afterwards.">
            <ol className="flex flex-col">
              {authorizationChain.steps.map((step, index) => (
                <li key={step.id} className="relative flex items-start gap-3 pb-3 last:pb-0">
                  {index < authorizationChain.steps.length - 1 ? <span className="absolute left-[13px] top-7 h-[calc(100%-1.75rem)] w-px bg-line" aria-hidden="true" /> : null}
                  <span className="relative z-10 flex size-7 shrink-0 items-center justify-center rounded-full border border-line bg-surface-raised font-mono text-[10px] text-accent-strong">
                    {index + 1}
                  </span>
                  <p className="pt-1 text-xs leading-5 text-foreground">{step.label}</p>
                </li>
              ))}
            </ol>
            <div className="mt-3 border-t border-line pt-3">
              <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">Owner-mediated capabilities</p>
              <ul className="mt-2 flex flex-col gap-1.5">
                {authorizationChain.capabilities.map((capability) => (
                  <li key={capability.id} className="text-[11px] leading-5 text-muted">
                    <span className="font-medium text-foreground">{capability.label}</span> · scope <span className="font-mono">{capability.scope}</span>
                    <span className="block">{capability.description}</span>
                  </li>
                ))}
              </ul>
            </div>
          </Panel>

          <Panel title="Restricted command policy" description={`Scope ${restrictedCommands.scope} · read-only probes only.`}>
            <ul className="grid gap-2 sm:grid-cols-2">
              {restrictedCommands.probes.map((probe) => (
                <li key={probe.id} className="rounded-xl border border-line bg-surface-raised/50 px-3 py-2">
                  <p className="font-mono text-[11px] text-foreground">{probe.id}</p>
                  <p className="mt-0.5 text-[11px] leading-5 text-muted">{probe.label} · {probe.description}</p>
                </li>
              ))}
            </ul>
            <p className="mt-3 text-[11px] leading-5 text-muted">{restrictedCommands.statement}</p>
            <p className="mt-2 flex items-start gap-2 text-[11px] leading-5 text-muted">
              <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-warn" aria-hidden="true" />
              <span>Smart TV (Samsung UE37D6500) has no companion or agent: only the monitor profile is available and no remote action can be queued for it.</span>
            </p>
          </Panel>
        </div>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Panel title="Owner activity history" description="Sign-in, re-authorization, renewal and revocation events recorded for the owner account.">
          {data.authEvents.length === 0 ? (
            <p className="text-xs text-muted">No owner authentication events recorded yet.</p>
          ) : (
            <div className="fx-scroll max-h-96 overflow-y-auto">
              <table className="w-full min-w-[30rem] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-line text-[10px] uppercase tracking-[0.16em] text-muted">
                    <th className="py-2 pr-3 font-semibold">When</th>
                    <th className="py-2 pr-3 font-semibold">Event</th>
                    <th className="py-2 pr-3 font-semibold">Outcome</th>
                    <th className="py-2 font-semibold">Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {data.authEvents.map((event) => (
                    <tr key={event.id} className="border-b border-line/60 align-top">
                      <td className="py-2 pr-3 font-mono text-[10px] text-muted">{formatDate(event.createdAt)}</td>
                      <td className="py-2 pr-3 text-foreground">{event.action.replace(/_/g, " ")}</td>
                      <td className="py-2 pr-3">
                        <StatusBadge tone={event.outcome === "success" ? "ok" : event.outcome === "rejected" || event.outcome === "rate_limited" ? "danger" : "warn"}>
                          {event.outcome.replace(/_/g, " ")}
                        </StatusBadge>
                      </td>
                      <td className="py-2 font-mono text-[10px] text-muted">{JSON.stringify(event.detail)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="Audit history" description="Newest workstation audit records: devices, owner authorizations and SHADOWCORE operations.">
          {data.audit.length === 0 ? (
            <p className="text-xs text-muted">No audit records yet.</p>
          ) : (
            <ul className="fx-scroll flex max-h-96 flex-col gap-2 overflow-y-auto pr-1">
              {data.audit.map((event) => (
                <li key={event.id} className="flex items-start justify-between gap-3 rounded-xl border border-line bg-surface-raised/50 px-3 py-2 text-xs">
                  <div className="min-w-0">
                    <p className="truncate text-foreground">{event.action.replace(/_/g, " ")}</p>
                    <p className="mt-0.5 truncate font-mono text-[10px] text-muted">
                      {event.category} · {event.target ?? "—"} · {event.outcome}
                    </p>
                  </div>
                  <span className="shrink-0 font-mono text-[10px] text-muted">{formatRelative(event.createdAt)}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {freshAuthDialog}
    </div>
  )
}
