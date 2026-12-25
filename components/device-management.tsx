"use client"

import { useEffect, useState, type FormEvent } from "react"
import useSWR from "swr"
import QRCode from "qrcode"
import { KeyRound, Laptop, Plus, QrCode, RefreshCw, Send, ShieldAlert, ShieldCheck, ShieldX, Stethoscope } from "lucide-react"
import { apiFetch, swrFetcher } from "@/lib/client-api"
import { DEVICE_PLATFORMS, PERMISSION_PROFILES, deriveConnectionState, type DevicePlatform, type PermissionProfile } from "@/lib/device-contract"
import { DIAGNOSTIC_PROBE_IDS, AGENT_DIAGNOSTIC_PROBES } from "@/lib/device-agent-policy"
import type { DeviceInspectionReport } from "@/lib/device-inspection"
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
  hasCredential: boolean
  credentialIssuedAt: string | null
  credentialExpiresAt: string | null
  heartbeatCount: number
  companionVersion: string
  capabilities: Record<string, boolean>
  pushRegistered: boolean
  lastHeartbeat: Record<string, unknown> | null
  platformFamily: "android" | "ios" | "other"
  platformVerified: boolean
  platformVerifiedAt: string | null
  keyStorage: "platform_authenticator" | "webcrypto_nonextractable" | "unknown"
  hasKeyAttestation: boolean
  inspection: DeviceInspectionReport | null
  inspectionReportedAt: string | null
}

type DeviceSummary = { total: number; awaitingPairing: number; paired: number; authorized: number; revoked: number; online: number }

type DeviceActionView = {
  id: string
  actionType: "ping" | "notify" | "permission_report" | "diagnostic_probe"
  message: string | null
  probe?: string | null
  status: "pending" | "executed" | "declined" | "expired" | "cancelled"
  createdAt: string
  expiresAt: string
  deliveredAt: string | null
  respondedAt: string | null
  result: Record<string, unknown> | null
}

type DeviceInspectionEntry = {
  id: number
  reportedAt: string
  source: string
  keyStorage: string
  inspection: DeviceInspectionReport
}

type DeviceDiagnostics = {
  device: Device
  connection: "online" | "offline"
  session: { active: boolean; issuedAt: string | null; expiresAt: string | null; remainingSeconds: number }
  actions: DeviceActionView[]
  inspections: DeviceInspectionEntry[]
  audit: Array<{ id: number; createdAt: string; actor: string; action: string; outcome: string; detail: Record<string, unknown> }>
}

const capabilityLabels: Array<[string, string]> = [
  ["voiceInput", "Voice input"],
  ["cameraInput", "Camera input"],
  ["notifications", "Notifications"],
  ["pushRegistration", "Push registration"],
  ["hardwareBackedKeys", "Hardware-backed key"],
  ["installedApp", "Installed app"],
]

const inspectionApiLabels: Array<[string, string]> = [
  ["getUserMedia", "Camera/mic capture"],
  ["enumerateDevices", "Device enumeration"],
  ["speechRecognition", "Speech recognition"],
  ["notification", "Notifications"],
  ["serviceWorker", "Service worker"],
  ["pushManager", "Push manager"],
  ["platformAuthenticator", "Platform authenticator"],
  ["bluetooth", "Bluetooth"],
  ["nfc", "NFC"],
  ["vibration", "Vibration"],
  ["wakeLock", "Wake lock"],
  ["share", "Share sheet"],
  ["indexedDb", "IndexedDB"],
  ["webCrypto", "WebCrypto"],
  ["screenOrientation", "Screen orientation"],
]

const keyStorageLabel: Record<Device["keyStorage"], string> = {
  platform_authenticator: "Platform authenticator (Keystore / Secure Enclave)",
  webcrypto_nonextractable: "Non-extractable WebCrypto P-256 key",
  unknown: "No device key registered",
}

function formatMegabytes(value: number): string {
  if (value >= 1024) return `${(value / 1024).toFixed(1)} GB`
  return `${value} MB`
}

function inspectionHeadline(inspection: DeviceInspectionReport | null): string {
  if (!inspection) return "No inspection report yet"
  return [inspection.manufacturer, inspection.model, inspection.osVersion].filter(Boolean).join(" · ") || inspection.platform
}

const actionLabels: Record<DeviceActionView["actionType"], string> = {
  ping: "Connectivity check",
  notify: "Notification",
  permission_report: "Permission report",
  diagnostic_probe: "Read-only diagnostic probe",
}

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
  const [qrDataUrl, setQrDataUrl] = useState("")
  const [qrError, setQrError] = useState("")
  const [actionNotice, setActionNotice] = useState("")
  const [diagnosticsId, setDiagnosticsId] = useState<string | null>(null)
  const [diagnostics, setDiagnostics] = useState<DeviceDiagnostics | null>(null)
  const [diagnosticsLoading, setDiagnosticsLoading] = useState(false)
  const [diagnosticsError, setDiagnosticsError] = useState("")
  const { requireFreshAuth, dialog: freshAuthDialog } = useFreshAuthorization()

  const devices = data?.devices ?? []
  const summary = data?.summary
  const variants = DEVICE_PLATFORMS.find((entry) => entry.id === platform)?.variants ?? []

  useEffect(() => {
    if (!revealed) return
    let cancelled = false
    const url = `${window.location.origin}/companion?code=${encodeURIComponent(revealed.pairingCode)}&device=${encodeURIComponent(revealed.deviceKey)}`
    QRCode.toDataURL(url, { errorCorrectionLevel: "M", margin: 1, width: 220, color: { dark: "#050a1cff", light: "#f2f6ffff" } })
      .then((dataUrl) => {
        if (cancelled) return
        setQrDataUrl(dataUrl)
        setQrError("")
      })
      .catch(() => {
        if (!cancelled) setQrError("QR code could not be rendered. Use the pairing code and device key manually.")
      })
    return () => {
      cancelled = true
    }
  }, [revealed])

  async function openDiagnostics(device: Device) {
    setDiagnosticsId(device.id)
    setDiagnosticsLoading(true)
    setDiagnosticsError("")
    try {
      setDiagnostics(await apiFetch<DeviceDiagnostics>(`/api/devices/${device.id}/diagnostics`))
    } catch (caught) {
      setDiagnostics(null)
      setDiagnosticsError(caught instanceof Error ? caught.message : "Device diagnostics could not be loaded.")
    } finally {
      setDiagnosticsLoading(false)
    }
  }

  async function queueAction(device: Device, type: DeviceActionView["actionType"]) {
    setActionError("")
    setActionNotice("")
    let message: string | undefined
    let probe: string | undefined
    if (type === "notify") {
      const input = window.prompt("Notification text for the device (max 200 characters)", "WHITE HACKER check-in")
      if (!input?.trim()) return
      message = input.trim()
    }
    if (type === "diagnostic_probe") {
      const input = window.prompt(
        `Allowlisted read-only probes only: ${DIAGNOSTIC_PROBE_IDS.map((id) => `${id} (${AGENT_DIAGNOSTIC_PROBES[id].label})`).join(", ")}`,
        "os_identity",
      )
      if (!input?.trim()) return
      if (!(DIAGNOSTIC_PROBE_IDS as readonly string[]).includes(input.trim())) {
        setActionError(`That probe is not allowlisted. Choose one of: ${DIAGNOSTIC_PROBE_IDS.join(", ")}. Arbitrary commands and arguments are never accepted.`)
        return
      }
      probe = input.trim()
    }
    const description = type === "ping"
      ? "connectivity check (ping)"
      : type === "notify"
        ? `notification “${message}”`
        : type === "diagnostic_probe"
          ? `read-only diagnostic probe (${probe})`
          : "permission report"
    if (!window.confirm(`Queue an owner-approved ${description} for ${device.name}? The device holder must also confirm it visibly on the device before it runs.`)) return
    const grant = await requireFreshAuth("device:action_queue")
    if (!grant) return
    setBusyId(device.id)
    try {
      await apiFetch(`/api/devices/${device.id}/actions`, {
        method: "POST",
        headers: { [OWNER_REAUTH_HEADER_DISPLAY]: grant },
        body: JSON.stringify({ type, ...(message ? { message } : {}), ...(probe ? { probe } : {}), confirmed: true }),
      })
      setActionNotice(`Action queued for ${device.name}. It expires in 5 minutes and waits for visible confirmation on the device.`)
      if (diagnosticsId === device.id) await openDiagnostics(device)
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : "Action could not be queued.")
    } finally {
      setBusyId(null)
    }
  }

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
      setQrDataUrl("")
      setQrError("")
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
    let headers: Record<string, string> | undefined
    if (action === "authorize" || action === "revoke") {
      const grant = await requireFreshAuth(action === "authorize" ? "device:authorize" : "device:revoke")
      if (!grant) return
      headers = { [OWNER_REAUTH_HEADER_DISPLAY]: grant }
    }
    setBusyId(device.id)
    try {
      const result = await apiFetch<{ pairingCode?: string; challengeExpiresAt?: string }>(`/api/devices/${device.id}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ action, ...extra }),
      })
      if (action === "new-code" && result.pairingCode) {
        setQrDataUrl("")
        setQrError("")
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
        Registered devices are never trusted automatically. Pairing proves possession of a short-lived code; authorization is a separate owner action that now requires fresh owner authorization (re-enter the owner password). SHADOWCORE HEART does not expose per-device authorization to signed service requests, so approvals are stored as local owner decisions and labelled as such. The Android and iPhone companion at <span className="font-mono text-foreground">/companion</span> reports what the physical device actually detected and signs its heartbeats with a device key. Windows and Kali/WSL2 agents may only run the four allowlisted read-only probes below. Smart TVs cannot be authorized with the standard profile. No remote shell, surveillance or arbitrary control exists in this workstation.
      </Notice>

      {actionNotice ? <Notice tone="ok">{actionNotice}</Notice> : null}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        <Panel title="Registered devices" description="Owner-scoped registry. Status, pairing and authorization are persisted in the WHITE HACKER database.">
          {isLoading ? <p className="text-sm text-muted">Loading device registry…</p> : null}
          {error ? <ErrorNote>Device registry unavailable: {error instanceof Error ? error.message : "unknown error"}</ErrorNote> : null}
          {actionError ? <div className="mb-3"><ErrorNote>{actionError}</ErrorNote></div> : null}
          {!isLoading && !error && devices.length === 0 ? (
            <EmptyState title="No devices registered">
              Use the form to add a Windows, Linux, Apple (iPhone/iPad), Android or other supported device. You will receive a device key, a one-time pairing code valid for 10 minutes, and a QR code the phone scans to open the companion.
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
                        <p className="mt-0.5 text-xs text-muted">
                          {device.platformDetail} · {device.inspection ? inspectionHeadline(device.inspection) : device.osVersion}
                        </p>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge tone={meta.tone}>{meta.label}</StatusBadge>
                      {device.platformVerified ? <StatusBadge tone="ok">Platform verified</StatusBadge> : null}
                      {device.status === "authorized" ? (
                        <StatusBadge tone={connection === "online" ? "ok" : "neutral"}>{connection === "online" ? "Online" : "Offline"}</StatusBadge>
                      ) : null}
                      {device.status === "paired" && connection === "online" ? (
                        <StatusBadge tone="warn">Connected · unauthorized</StatusBadge>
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
                    <KeyValue label="Device session">
                      {device.hasCredential ? `Credential active · expires ${formatDate(device.credentialExpiresAt)}` : "No enrolled credential"}
                    </KeyValue>
                    <KeyValue label="Heartbeats">{device.heartbeatCount > 0 ? `${device.heartbeatCount} · companion ${device.companionVersion || "unknown"}` : "None received"}</KeyValue>
                    <KeyValue label="Capabilities">
                      {capabilityLabels.filter(([key]) => device.capabilities[key]).length > 0
                        ? capabilityLabels.filter(([key]) => device.capabilities[key]).map(([, label]) => label).join(", ")
                        : "No companion report yet"}
                    </KeyValue>
                    <KeyValue label="Platform verification">
                      {device.platformVerified
                        ? `Verified ${formatDate(device.platformVerifiedAt)} · ${device.platformFamily}`
                        : device.inspection
                          ? "Inspection does not match registered platform"
                          : "No runtime inspection yet"}
                    </KeyValue>
                    <KeyValue label="Device key storage">{keyStorageLabel[device.keyStorage]}{device.hasKeyAttestation ? " · credential registered" : ""}</KeyValue>
                    <KeyValue label="Inspection reported">{device.inspectionReportedAt ? `${formatDate(device.inspectionReportedAt)} (${formatRelative(device.inspectionReportedAt)})` : "Never"}</KeyValue>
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
                    <button type="button" onClick={() => void openDiagnostics(device)} className={secondaryButtonClass}>
                      <Stethoscope className="size-4" /> Diagnostics
                    </button>
                  </div>

                  {device.status === "authorized" && device.permissionProfile === "standard" ? (
                    <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-line pt-3">
                      <p className="mr-1 text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">Owner-approved actions</p>
                      <button type="button" disabled={busy} onClick={() => void queueAction(device, "ping")} className={secondaryButtonClass}>
                        <Send className="size-4" /> Ping
                      </button>
                      <button type="button" disabled={busy} onClick={() => void queueAction(device, "notify")} className={secondaryButtonClass}>
                        <Send className="size-4" /> Notify
                      </button>
                      <button type="button" disabled={busy} onClick={() => void queueAction(device, "permission_report")} className={secondaryButtonClass}>
                        <Send className="size-4" /> Permission report
                      </button>
                      {device.platform === "windows" || device.platform === "linux" ? (
                        <button type="button" disabled={busy} onClick={() => void queueAction(device, "diagnostic_probe")} className={secondaryButtonClass}>
                          <Send className="size-4" /> Restricted probe
                        </button>
                      ) : null}
                    </div>
                  ) : device.status === "authorized" ? (
                    <p className="mt-3 border-t border-line pt-3 text-[11px] leading-5 text-muted">Remote actions stay disabled under the monitor profile. Authorize the standard profile to allow owner-approved diagnostics.</p>
                  ) : device.status === "paired" ? (
                    <p className="mt-3 border-t border-line pt-3 text-[11px] leading-5 text-muted">Paired but not authorized. Open <span className="font-mono text-foreground">/companion</span> on the Android phone or iPhone to connect, then authorize this device to allow approved actions.</p>
                  ) : null}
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
                {qrDataUrl ? (
                  <div className="flex flex-col items-center gap-2 rounded-xl border border-line bg-background p-4">
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img src={qrDataUrl} alt={`Enrollment QR code for ${revealed.deviceName}`} width={220} height={220} className="rounded-lg" />
                    <p className="flex items-center gap-1.5 text-[11px] text-muted"><QrCode className="size-3.5" aria-hidden="true" /> Scan with the Android or iPhone camera to open the companion app pre-filled.</p>
                    <p className="break-all text-center font-mono text-[10px] leading-4 text-muted">{`${typeof window !== "undefined" ? window.location.origin : ""}/companion?code=${revealed.pairingCode}&device=${revealed.deviceKey}`}</p>
                  </div>
                ) : null}
                {qrError ? <ErrorNote>{qrError}</ErrorNote> : null}
                <KeyValue label="Device key"><span className="font-mono text-xs">{revealed.deviceKey}</span></KeyValue>
                <pre className="fx-scroll overflow-x-auto rounded-xl border border-line bg-background p-3 font-mono text-[11px] leading-5 text-muted">
{`POST /api/devices/enroll
Content-Type: application/json

{
  "deviceKey": "${revealed.deviceKey}",
  "pairingCode": "${revealed.pairingCode}",
  "publicKey": "<P-256 or Ed25519 public key PEM, optional>",
  "osVersion": "reported version",
  "inspection": { "platform": "android | ios", "model": "…", "storage": { … }, "apis": { … } },
  "keyStorage": "platform_authenticator | webcrypto_nonextractable | unknown",
  "platformCredentialId": "<optional WebAuthn credential id>"
}`}
                </pre>
                <p className="text-[11px] leading-5 text-muted">
                  The QR code carries only the enrollment URL, the one-time pairing code and the public device key — never the long-lived device credential, which is issued once to the phone after the code is verified. The companion web app at <span className="font-mono text-foreground">/companion</span> enrols both Android phones and iPhone/iPad (register Apple → iPhone or iPad). Windows, Linux and TV agents are not shipped yet.
                </p>
                <button type="button" onClick={() => { setRevealed(null); setQrDataUrl(""); setQrError("") }} className={secondaryButtonClass}>Dismiss credentials</button>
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
              <li className="flex items-center gap-2"><ShieldAlert className="size-3.5 text-warn" /> <span><span className="text-foreground">Connected · unauthorized</span> — a paired device is sending heartbeats but has no permission profile yet.</span></li>
              <li className="flex items-center gap-2"><ShieldCheck className="size-3.5 text-ok" /> <span><span className="text-foreground">Platform verified</span> — the phone reported at runtime that its OS family matches the device type you registered, and its inspection is stored below.</span></li>
            </ul>
          </Panel>
        </div>
      </div>

      {diagnosticsId ? (
        <Panel
          title={diagnostics ? `Device diagnostics · ${diagnostics.device.name}` : "Device diagnostics"}
          description="Owner-scoped connection diagnostics, owner-approved action history and device audit records."
          actions={<button type="button" onClick={() => { setDiagnosticsId(null); setDiagnostics(null); setDiagnosticsError("") }} className={secondaryButtonClass}>Close</button>}
        >
          {diagnosticsLoading ? <p className="text-sm text-muted">Loading diagnostics…</p> : null}
          {diagnosticsError ? <ErrorNote>{diagnosticsError}</ErrorNote> : null}
          {diagnostics ? (
            <div className="flex flex-col gap-5">
              <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <KeyValue label="Connection">
                  <StatusBadge tone={diagnostics.connection === "online" ? "ok" : "neutral"}>{diagnostics.connection}</StatusBadge>
                </KeyValue>
                <KeyValue label="Device state">
                  <StatusBadge tone={diagnostics.device.status === "authorized" ? "ok" : diagnostics.device.status === "revoked" ? "danger" : "warn"}>{diagnostics.device.status.replace("_", " ")}</StatusBadge>
                </KeyValue>
                <KeyValue label="Session credential">
                  {diagnostics.session.active ? `Active · expires ${formatDate(diagnostics.session.expiresAt)}` : diagnostics.device.hasCredential ? "Expired — new pairing code required" : "None"}
                </KeyValue>
                <KeyValue label="Heartbeats">{diagnostics.device.heartbeatCount} received{diagnostics.device.companionVersion ? ` · companion ${diagnostics.device.companionVersion}` : ""}</KeyValue>
                <KeyValue label="Last reported OS">{diagnostics.device.osVersion || "—"}</KeyValue>
                <KeyValue label="Capabilities">
                  {capabilityLabels.filter(([key]) => diagnostics.device.capabilities[key]).length > 0
                    ? capabilityLabels.filter(([key]) => diagnostics.device.capabilities[key]).map(([, label]) => label).join(", ")
                    : "No companion report yet"}
                </KeyValue>
                <KeyValue label="Push registration">{diagnostics.device.pushRegistered ? "Registered" : "Not registered"}</KeyValue>
                <KeyValue label="Last network">{typeof diagnostics.device.lastHeartbeat?.network === "string" ? diagnostics.device.lastHeartbeat.network : "—"}</KeyValue>
                <KeyValue label="Platform verification">
                  {diagnostics.device.platformVerified ? `Verified · ${diagnostics.device.platformFamily}` : "Not verified"}
                </KeyValue>
                <KeyValue label="Key storage">{keyStorageLabel[diagnostics.device.keyStorage]}</KeyValue>
              </dl>

              {diagnostics.device.inspection ? (
                <div className="rounded-2xl border border-line bg-surface-raised/60 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">Device inspection report</h3>
                    <span className="text-[11px] text-muted">
                      Reported by the device{diagnostics.device.inspectionReportedAt ? ` · ${formatRelative(diagnostics.device.inspectionReportedAt)}` : ""}
                    </span>
                  </div>
                  <dl className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    <KeyValue label="Model">{inspectionHeadline(diagnostics.device.inspection)}</KeyValue>
                    <KeyValue label="Browser">{diagnostics.device.inspection.browser || "Unknown"}</KeyValue>
                    <KeyValue label="Storage (browser quota)">
                      {diagnostics.device.inspection.storage
                        ? `${formatMegabytes(diagnostics.device.inspection.storage.availableMb)} free of ${formatMegabytes(diagnostics.device.inspection.storage.quotaMb)}`
                        : "Unavailable"}
                    </KeyValue>
                    <KeyValue label="Hardware">
                      {[
                        diagnostics.device.inspection.memory?.hardwareConcurrency ? `${diagnostics.device.inspection.memory.hardwareConcurrency} cores` : null,
                        diagnostics.device.inspection.memory?.deviceMemoryGb ? `${diagnostics.device.inspection.memory.deviceMemoryGb} GB memory` : null,
                        diagnostics.device.inspection.devices.cameras !== null ? `${diagnostics.device.inspection.devices.cameras} camera(s)` : null,
                        diagnostics.device.inspection.devices.microphones !== null ? `${diagnostics.device.inspection.devices.microphones} mic(s)` : null,
                      ].filter(Boolean).join(" · ") || "Not exposed by this browser"}
                    </KeyValue>
                    <KeyValue label="Network">
                      {diagnostics.device.inspection.network
                        ? [
                            diagnostics.device.inspection.network.online ? "online" : "offline",
                            diagnostics.device.inspection.network.type !== "unknown" ? diagnostics.device.inspection.network.type : null,
                            diagnostics.device.inspection.network.effectiveType !== "unknown" ? diagnostics.device.inspection.network.effectiveType : null,
                          ].filter(Boolean).join(" · ")
                        : "Unavailable"}
                    </KeyValue>
                    <KeyValue label="Permissions">
                      {`mic: ${diagnostics.device.inspection.permissions.microphone} · camera: ${diagnostics.device.inspection.permissions.camera} · notifications: ${diagnostics.device.inspection.permissions.notifications}`}
                    </KeyValue>
                    <KeyValue label="Platform authenticator">{diagnostics.device.inspection.platformAuthenticatorAvailable ? "Available" : "Not available"}</KeyValue>
                    <KeyValue label="Installed app">{diagnostics.device.inspection.standalone ? "Yes (Home Screen)" : "Browser tab"}</KeyValue>
                  </dl>
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {inspectionApiLabels
                      .filter(([key]) => diagnostics.device.inspection?.apis[key as keyof DeviceInspectionReport["apis"]])
                      .map(([key, label]) => <StatusBadge key={key} tone="accent">{label}</StatusBadge>)}
                  </div>
                  {diagnostics.inspections.length > 1 ? (
                    <p className="mt-3 text-[11px] text-muted">
                      {diagnostics.inspections.length} inspection reports retained · previous report {formatDate(diagnostics.inspections[1].reportedAt)} ({diagnostics.inspections[1].source})
                    </p>
                  ) : null}
                </div>
              ) : (
                <Notice tone="neutral">
                  No runtime inspection has been reported yet. Open the companion on the physical Android phone or iPhone and run device inspection; nothing is inferred until the device itself reports.
                </Notice>
              )}

              <div className="grid gap-5 lg:grid-cols-2">
                <div>
                  <h3 className="mb-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">Owner-approved actions</h3>
                  {diagnostics.actions.length === 0 ? (
                    <p className="text-xs text-muted">No actions have been queued for this device.</p>
                  ) : (
                    <ul className="flex flex-col gap-2">
                      {diagnostics.actions.map((action) => (
                        <li key={action.id} className="rounded-xl border border-line bg-surface-raised/60 p-3 text-xs leading-5 text-muted">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-medium text-foreground">{actionLabels[action.actionType] ?? action.actionType}</span>
                            <StatusBadge tone={action.status === "executed" ? "ok" : action.status === "declined" || action.status === "expired" || action.status === "cancelled" ? "danger" : "warn"}>{action.status}</StatusBadge>
                          </div>
                          {action.message ? <p className="mt-1 break-words text-foreground">{action.message}</p> : null}
                          <p className="mt-1">Queued {formatDate(action.createdAt)} · device confirmed {action.respondedAt ? formatDate(action.respondedAt) : "not yet"}</p>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div>
                  <h3 className="mb-2 text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">Audit history</h3>
                  {diagnostics.audit.length === 0 ? (
                    <p className="text-xs text-muted">No audit events recorded for this device.</p>
                  ) : (
                    <ul className="fx-scroll flex max-h-72 flex-col gap-2 overflow-y-auto pr-1">
                      {diagnostics.audit.map((event) => (
                        <li key={event.id} className="rounded-xl border border-line bg-surface-raised/60 p-3 text-xs leading-5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-medium text-foreground">{event.action.replaceAll("_", " ")}</span>
                            <span className="text-muted">{formatDate(event.createdAt)}</span>
                          </div>
                          <p className="mt-0.5 text-muted">{event.actor} · {event.outcome}</p>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </div>
          ) : null}
        </Panel>
      ) : null}

      {freshAuthDialog}
    </div>
  )
}
