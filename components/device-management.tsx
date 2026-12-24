"use client"

import { useState, type FormEvent } from "react"
import useSWR from "swr"
import { KeyRound, Laptop, Plus, RefreshCw, ShieldAlert, ShieldCheck, ShieldX } from "lucide-react"
import { apiFetch, swrFetcher } from "@/lib/client-api"
import { DEVICE_PLATFORMS, PERMISSION_PROFILES, deriveConnectionState, type DevicePlatform, type PermissionProfile } from "@/lib/device-contract"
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

type Device = {
  id: string
  name: string
  platform: DevicePlatform
  platformDetail: string
  osVersion: string
  deviceKey: string
  hasPublicKey: boolean
  status: "awaiting_pairing" | "paired" | "authorized" | "revoked"
  permissionProfile: PermissionProfile
  authorizationSource: string | null
  heartAuthorization: string
  registeredAt: string
  pairedAt: string | null
  authorizedAt: string | null
  lastSeenAt: string | null
  revokedAt: string | null
  pairing: { pending: boolean; expiresAt: string | null; attempts: number } | null
}

type DeviceSummary = { total: number; awaitingPairing: number; paired: number; authorized: number; revoked: number; online: number }

const statusMeta: Record<Device["status"], { label: string; tone: Tone }> = {
  awaiting_pairing: { label: "Awaiting pairing", tone: "warn" },
  paired: { label: "Paired", tone: "accent" },
  authorized: { label: "Authorized", tone: "ok" },
  revoked: { label: "Revoked", tone: "danger" },
}

export function DeviceManagement() {
  const { data, error, isLoading, mutate } = useSWR<{ devices: Device[]; summary: DeviceSummary }>("/api/devices", swrFetcher, { refreshInterval: 30_000 })
  const [name, setName] = useState("")
  const [platform, setPlatform] = useState<DevicePlatform>("windows")
  const [platformDetail, setPlatformDetail] = useState<string>(DEVICE_PLATFORMS[0].variants[0])
  const [osVersion, setOsVersion] = useState("")
  const [creating, setCreating] = useState(false)
  const [formError, setFormError] = useState("")
  const [actionError, setActionError] = useState("")
  const [busyId, setBusyId] = useState<string | null>(null)
  const [revealed, setRevealed] = useState<{ deviceId: string; deviceName: string; deviceKey: string; pairingCode: string; expiresAt: string } | null>(null)

  const devices = data?.devices ?? []
  const summary = data?.summary
  const variants = DEVICE_PLATFORMS.find((entry) => entry.id === platform)?.variants ?? []

  const changePlatform = (next: DevicePlatform) => {
    setPlatform(next)
    const first = DEVICE_PLATFORMS.find((entry) => entry.id === next)?.variants[0]
    setPlatformDetail(first ?? "")
  }

  async function addDevice(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setFormError("")
    setCreating(true)
    try {
      const result = await apiFetch<{ device: Device; pairingCode: string; challengeExpiresAt: string }>("/api/devices", {
        method: "POST",
        body: JSON.stringify({ name, platform, platformDetail, osVersion }),
      })
      setRevealed({
        deviceId: result.device.id,
        deviceName: result.device.name,
        deviceKey: result.device.deviceKey,
        pairingCode: result.pairingCode,
        expiresAt: result.challengeExpiresAt,
      })
      setName("")
      setOsVersion("")
      await mutate()
    } catch (caught) {
      setFormError(caught instanceof Error ? caught.message : "Device could not be registered.")
    } finally {
      setCreating(false)
    }
  }

  async function act(device: Device, action: "rename" | "new-code" | "authorize" | "revoke", extra: Record<string, unknown> = {}) {
    setActionError("")
    if (action === "rename") {
      const nextName = window.prompt("Rename device", device.name)
      if (!nextName?.trim()) return
      extra = { name: nextName.trim() }
    }
    if (action === "revoke" && !window.confirm(`Revoke ${device.name}? It will lose all permissions immediately.`)) return
    setBusyId(device.id)
    try {
      const result = await apiFetch<{ pairingCode?: string; challengeExpiresAt?: string }>(`/api/devices/${device.id}`, {
        method: "PATCH",
        body: JSON.stringify({ action, ...extra }),
      })
      if (action === "new-code" && result.pairingCode) {
        setRevealed({ deviceId: device.id, deviceName: device.name, deviceKey: device.deviceKey, pairingCode: result.pairingCode, expiresAt: result.challengeExpiresAt ?? "" })
      }
      await mutate()
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : "Device action failed.")
    } finally {
      setBusyId(null)
    }
  }

  async function authorize(device: Device) {
    const profile = window.prompt("Permission profile: type 'monitor' or 'standard'", "monitor")
    if (!profile || !(profile === "monitor" || profile === "standard")) return
    await act(device, "authorize", { permissionProfile: profile })
  }

  return (
    <div className="flex flex-col gap-5">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <StatTile label="Registered" value={summary?.total ?? "—"} hint="Owner-scoped device records" />
        <StatTile label="Awaiting pairing" value={summary?.awaitingPairing ?? "—"} tone={summary?.awaitingPairing ? "warn" : "neutral"} hint="Short-lived code outstanding" />
        <StatTile label="Paired" value={summary?.paired ?? "—"} hint="Identity confirmed by code" />
        <StatTile label="Authorized" value={summary?.authorized ?? "—"} tone={summary?.authorized ? "ok" : "neutral"} hint="Local owner approval on record" />
        <StatTile label="Online now" value={summary?.online ?? "—"} hint="Seen within the last 5 minutes" />
      </div>

      <Notice tone="accent">
        Registered devices are never trusted automatically. Pairing proves possession of a short-lived code; authorization is a separate owner action. SHADOWCORE HEART does not expose per-device authorization to signed service requests, so approvals are stored as local owner decisions and labelled as such. No remote shell, surveillance or arbitrary control exists in this workstation.
      </Notice>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        <Panel title="Registered devices" description="Owner-scoped registry. Status, pairing and authorization are persisted in the WHITE HACKER database.">
          {isLoading ? <p className="text-sm text-muted">Loading device registry…</p> : null}
          {error ? <ErrorNote>Device registry unavailable: {error instanceof Error ? error.message : "unknown error"}</ErrorNote> : null}
          {actionError ? <div className="mb-3"><ErrorNote>{actionError}</ErrorNote></div> : null}
          {!isLoading && !error && devices.length === 0 ? (
            <EmptyState title="No devices registered">
              Use the form to add a Windows, Linux, Apple, Android or other supported device. You will receive a device key and a one-time pairing code valid for 10 minutes.
            </EmptyState>
          ) : null}

          <ul className="flex flex-col gap-3">
            {devices.map((device) => {
              const connection = deriveConnectionState(device)
              const meta = statusMeta[device.status]
              const busy = busyId === device.id
              return (
                <li key={device.id} className="rounded-2xl border border-line bg-surface-raised/60 p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="flex min-w-0 items-start gap-3">
                      <span className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-xl border border-line bg-surface text-accent">
                        <Laptop className="size-4" aria-hidden="true" />
                      </span>
                      <div className="min-w-0">
                        <p className="truncate text-sm font-semibold text-foreground">{device.name}</p>
                        <p className="mt-0.5 text-xs text-muted">{device.platformDetail} · {device.osVersion}</p>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge tone={meta.tone}>{meta.label}</StatusBadge>
                      {device.status === "authorized" ? (
                        <StatusBadge tone={connection === "online" ? "ok" : "neutral"}>{connection === "online" ? "Online" : "Offline"}</StatusBadge>
                      ) : null}
                    </div>
                  </div>

                  <dl className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    <KeyValue label="Device ID"><span className="font-mono text-xs">{device.deviceKey}</span></KeyValue>
                    <KeyValue label="Registered">{formatDate(device.registeredAt)}</KeyValue>
                    <KeyValue label="Last seen">{device.lastSeenAt ? `${formatDate(device.lastSeenAt)} (${formatRelative(device.lastSeenAt)})` : "never"}</KeyValue>
                    <KeyValue label="Pairing">{device.pairedAt ? `Paired ${formatDate(device.pairedAt)}` : device.pairing?.pending ? `Code expires ${formatDate(device.pairing.expiresAt)}` : "No active code"}</KeyValue>
                    <KeyValue label="Permission profile">{device.status === "authorized" ? PERMISSION_PROFILES[device.permissionProfile] : "None granted"}</KeyValue>
                    <KeyValue label="Authorization source">
                      {device.status === "authorized" ? `Local owner approval · HEART: ${device.heartAuthorization.replace("_", " ")}` : "—"}
                    </KeyValue>
                  </dl>

                  {device.status === "awaiting_pairing" && device.pairing ? (
                    <p className="mt-3 rounded-lg border border-warn/25 bg-warn/[0.06] px-3 py-2 text-[11px] leading-5 text-muted">
                      Paired attempts on this code: {device.pairing.attempts}. The code is shown once when issued and expires after 10 minutes or 5 attempts.
                    </p>
                  ) : null}

                  <div className="mt-4 flex flex-wrap gap-2">
                    <button type="button" disabled={busy || device.status === "revoked"} onClick={() => void act(device, "rename")} className={secondaryButtonClass}>Rename</button>
                    {device.status === "awaiting_pairing" ? (
                      <button type="button" disabled={busy} onClick={() => void act(device, "new-code")} className={secondaryButtonClass}>
                        <RefreshCw className="size-4" /> New pairing code
                      </button>
                    ) : null}
                    {device.status === "paired" ? (
                      <button type="button" disabled={busy} onClick={() => void authorize(device)} className={primaryButtonClass}>
                        <ShieldCheck className="size-4" /> Authorize locally
                      </button>
                    ) : null}
                    {device.status !== "revoked" ? (
                      <button type="button" disabled={busy} onClick={() => void act(device, "revoke")} className={`${secondaryButtonClass} text-danger`}>
                        <ShieldX className="size-4" /> Revoke
                      </button>
                    ) : null}
                  </div>
                </li>
              )
            })}
          </ul>
        </Panel>

        <div className="flex flex-col gap-5">
          <Panel title="Add device" description="Register a personal device and issue its pairing credentials.">
            <form onSubmit={addDevice} className="flex flex-col gap-3">
              <label className="flex flex-col gap-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">
                Device name
                <input value={name} onChange={(event) => setName(event.target.value)} required maxLength={80} placeholder="Workstation · office" className={`${inputClass} font-normal normal-case tracking-normal`} />
              </label>
              <label className="flex flex-col gap-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">
                Platform
                <select value={platform} onChange={(event) => changePlatform(event.target.value as DevicePlatform)} className={inputClass}>
                  {DEVICE_PLATFORMS.map((entry) => <option key={entry.id} value={entry.id}>{entry.label}</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">
                Device type
                <select value={platformDetail} onChange={(event) => setPlatformDetail(event.target.value)} className={inputClass}>
                  {variants.map((variant) => <option key={variant} value={variant}>{variant}</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">
                Operating-system version
                <input value={osVersion} onChange={(event) => setOsVersion(event.target.value)} required maxLength={60} placeholder="e.g. 24.04, iOS 19.1" className={`${inputClass} font-normal normal-case tracking-normal`} />
              </label>
              {formError ? <ErrorNote>{formError}</ErrorNote> : null}
              <button type="submit" disabled={creating} className={primaryButtonClass}>
                <Plus className="size-4" /> {creating ? "Registering…" : "Register device"}
              </button>
            </form>
          </Panel>

          {revealed ? (
            <Panel title="Pairing credentials" description="Shown once. Deliver them to the device over a trusted channel.">
              <div className="flex flex-col gap-3">
                <div className="rounded-xl border border-accent/30 bg-accent/[0.08] p-4 text-center">
                  <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-accent-strong">Pairing code · {revealed.deviceName}</p>
                  <p className="mt-2 font-mono text-3xl font-semibold tracking-[0.2em] text-foreground">{revealed.pairingCode}</p>
                  <p className="mt-2 text-[11px] text-muted">Expires {formatDate(revealed.expiresAt)} · single use · 5 attempts</p>
                </div>
                <KeyValue label="Device key"><span className="font-mono text-xs">{revealed.deviceKey}</span></KeyValue>
                <pre className="fx-scroll overflow-x-auto rounded-xl border border-line bg-background p-3 font-mono text-[11px] leading-5 text-muted">
{`POST /api/devices/enroll
Content-Type: application/json

{
  "deviceKey": "${revealed.deviceKey}",
  "pairingCode": "${revealed.pairingCode}",
  "publicKey": "<optional Ed25519 public key PEM>",
  "osVersion": "optional reported version"
}`}
                </pre>
                <p className="text-[11px] leading-5 text-muted">
                  Companion agents for Windows, Linux, Apple and Android are not shipped yet. Until one exists this endpoint is the documented contract; heartbeat reporting and remote capabilities stay unavailable.
                </p>
                <button type="button" onClick={() => setRevealed(null)} className={secondaryButtonClass}>Dismiss credentials</button>
              </div>
            </Panel>
          ) : null}

          <Panel title="Enrollment states" description="How WHITE HACKER classifies each device.">
            <ul className="flex flex-col gap-2 text-xs leading-5 text-muted">
              <li className="flex items-center gap-2"><KeyRound className="size-3.5 text-warn" /> <span><span className="text-foreground">Awaiting pairing</span> — registered, code outstanding.</span></li>
              <li className="flex items-center gap-2"><ShieldCheck className="size-3.5 text-accent" /> <span><span className="text-foreground">Paired</span> — code verified, identity recorded.</span></li>
              <li className="flex items-center gap-2"><ShieldCheck className="size-3.5 text-ok" /> <span><span className="text-foreground">Authorized</span> — owner granted a bounded profile.</span></li>
              <li className="flex items-center gap-2"><ShieldX className="size-3.5 text-danger" /> <span><span className="text-foreground">Revoked</span> — permissions cleared immediately.</span></li>
              <li className="flex items-center gap-2"><ShieldAlert className="size-3.5 text-muted" /> <span>Online/offline is derived from the last reported heartbeat; without a companion agent a paired device reports offline.</span></li>
            </ul>
          </Panel>
        </div>
      </div>
    </div>
  )
}
