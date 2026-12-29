"use client"

import { useState } from "react"
import useSWR from "swr"
import { Check, Copy, KeyRound, Save, Trash2 } from "lucide-react"
import { apiFetch, swrFetcher } from "@/lib/client-api"
import { OWNER_REAUTH_HEADER } from "@/lib/owner-fresh-auth-shared"
import { useFreshAuthorization } from "@/components/fresh-authorization"
import {
  ErrorNote,
  Notice,
  Panel,
  StatusBadge,
  formatDate,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
  type Tone,
} from "@/components/ui/primitives"

export type ShadowcoreConfigCheck = {
  field: string
  envName: string
  label: string
  group: "connection" | "device" | "owner" | "local-engine"
  required: boolean
  present: boolean
  valid: boolean
  source: "environment" | "portal" | "default" | "missing"
  issue: string | null
  formatHint: string
  usedFor: string
  secret: boolean
}

export type ShadowcoreActivationItem = {
  id: string
  label: string
  state: "complete" | "pending" | "blocked" | "unverified"
  verifiedBy: "configuration" | "signed_probe" | "revocation_queue" | null
  detail: string
}

export type ShadowcoreActivationChecklist = {
  items: ShadowcoreActivationItem[]
  complete: number
  total: number
  readyForActivation: boolean
}

export type ShadowcorePermissionDescriptor = {
  id: string
  label: string
  access: "read" | "write" | "review" | "delete" | "query" | "device"
  description: string
  explicitOnly: boolean
  irreversible: boolean
}

export type ShadowcoreConfigReport = {
  checks: ShadowcoreConfigCheck[]
  missing: string[]
  invalid: string[]
  serviceChannel: { configured: boolean; anyPresent: boolean }
  deviceCredential: { configured: boolean; valid: boolean; anyPresent: boolean }
  publicKeyPem: string | null
  publicKeyFingerprint: string | null
  requestedPermissions: string[]
  requestablePermissions: string[]
  explicitOnlyPermissions: string[]
  permissionCatalog: ShadowcorePermissionDescriptor[]
  mandatoryPermissions: string[]
  ownerIdentity: { accountId: string | null; accountSource: string; deviceId: string | null; deviceConfigured: boolean }
  activationSteps: Array<{ title: string; detail: string }>
  activationChecklist: ShadowcoreActivationChecklist
  portalStore: {
    available: boolean
    configured: boolean
    reason: string | null
    updatedAt: string | null
    updatedBy: string | null
  }
}

const LEARNING_DELETE_PERMISSION = "learning:delete"

const ACCESS_LABEL: Record<ShadowcorePermissionDescriptor["access"], string> = {
  read: "read",
  write: "write",
  review: "review",
  delete: "delete",
  query: "query",
  device: "device",
}

type FormField = {
  field: string
  label: string
  kind: "text" | "password" | "pem"
  autoComplete?: string
  placeholder?: string
}

const FORM_FIELDS: FormField[] = [
  { field: "origin", label: "SHADOWCORE origin", kind: "text", placeholder: "https://shadowcore.example.com" },
  { field: "keyId", label: "Service key ID", kind: "text", placeholder: "white-hacker-2026-01" },
  { field: "privateKey", label: "Ed25519 signing private key (PKCS#8 PEM)", kind: "pem", placeholder: "-----BEGIN PRIVATE KEY-----" },
  { field: "deviceId", label: "FX1 device ID (UUID)", kind: "text", placeholder: "00000000-0000-0000-0000-000000000000" },
  { field: "deviceToken", label: "FX1 device token", kind: "password" },
  { field: "accountId", label: "FX1 account ID (optional)", kind: "text", placeholder: "fx1_… (leave empty to derive from owner email)" },
  { field: "engineUrl", label: "Local engine URL (optional)", kind: "text", placeholder: "http://127.0.0.1:8765" },
  { field: "localEngineToken", label: "Local engine token (optional)", kind: "password" },
]

const SOURCE_LABEL: Record<ShadowcoreConfigCheck["source"], string> = {
  environment: "Environment variable",
  portal: "Encrypted portal store",
  default: "Default",
  missing: "Not configured",
}

function stateFor(check: ShadowcoreConfigCheck): { tone: Tone; label: string } {
  if (!check.present) return check.required ? { tone: "warn", label: "Missing" } : { tone: "neutral", label: "Optional" }
  if (!check.valid) return { tone: "danger", label: "Invalid" }
  return { tone: "ok", label: "Valid" }
}

const CHECKLIST_STATE: Record<ShadowcoreActivationItem["state"], { tone: Tone; label: string }> = {
  complete: { tone: "ok", label: "Complete" },
  pending: { tone: "warn", label: "Action required" },
  blocked: { tone: "danger", label: "Blocked" },
  unverified: { tone: "neutral", label: "Not verified yet" },
}

const VERIFIED_BY_LABEL: Record<NonNullable<ShadowcoreActivationItem["verifiedBy"]>, string> = {
  configuration: "configuration",
  signed_probe: "signed probe",
  revocation_queue: "revocation queue",
}

export function ShadowcoreConfiguration({
  onSaved,
  activationChecklist,
}: {
  onSaved?: () => void
  activationChecklist?: ShadowcoreActivationChecklist | null
}) {
  const { data, error, isLoading, mutate } = useSWR<ShadowcoreConfigReport>("/api/shadowcore/config", swrFetcher)
  const [values, setValues] = useState<Record<string, string>>({})
  const [allowLoopback, setAllowLoopback] = useState(false)
  const [permissions, setPermissions] = useState<string[] | null>(null)
  const [saving, setSaving] = useState(false)
  const [clearing, setClearing] = useState(false)
  const [savedAt, setSavedAt] = useState<string | null>(null)
  const [submitError, setSubmitError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const { requireFreshAuth, dialog: freshAuthDialog } = useFreshAuthorization()

  const checkFor = (field: string) => data?.checks.find((check) => check.field === field)
  const selectedPermissions = permissions ?? data?.requestedPermissions ?? []
  const checklist = activationChecklist ?? data?.activationChecklist ?? null

  function updateValue(field: string, value: string) {
    setValues((previous) => ({ ...previous, [field]: value }))
    setSubmitError(null)
    setSavedAt(null)
  }

  async function save() {
    setSaving(true)
    setSubmitError(null)
    try {
      const payload: Record<string, unknown> = { requestedPermissions: selectedPermissions }
      for (const [field, value] of Object.entries(values)) {
        if (value.trim()) payload[field] = value
      }
      if (allowLoopback) payload.allowInsecureLocalDev = true
      const touchesEngine = ["engineUrl", "localEngineToken"].some((field) => {
        const value = payload[field]
        return typeof value === "string" && value.trim().length > 0
      })
      const grants: string[] = []
      if (touchesEngine) {
        const grant = await requireFreshAuth("engine:config_write")
        if (!grant) {
          setSubmitError("Fresh owner authorization is required to change the engine URL or token.")
          return
        }
        grants.push(grant)
      }
      const deletePermissionBefore = data?.requestedPermissions.includes(LEARNING_DELETE_PERMISSION) ?? false
      const deletePermissionAfter = selectedPermissions.includes(LEARNING_DELETE_PERMISSION)
      if (deletePermissionBefore !== deletePermissionAfter) {
        const grant = await requireFreshAuth("shadowcore:delete_permission")
        if (!grant) {
          setSubmitError("Fresh owner authorization is required to grant or revoke the learning:delete permission.")
          return
        }
        grants.push(grant)
      }
      const headers: Record<string, string> = grants.length > 0 ? { [OWNER_REAUTH_HEADER]: grants.join(",") } : {}
      const report = await apiFetch<ShadowcoreConfigReport>("/api/shadowcore/config", {
        method: "POST",
        body: JSON.stringify(payload),
        headers,
      })
      await mutate(report, { revalidate: false })
      setValues({})
      setAllowLoopback(false)
      setPermissions(null)
      setSavedAt(new Date().toISOString())
      onSaved?.()
    } catch (caught) {
      setSubmitError(caught instanceof Error ? caught.message : "The configuration could not be saved.")
    } finally {
      setSaving(false)
    }
  }

  async function clearPortal() {
    setClearing(true)
    setSubmitError(null)
    try {
      const clearsStoredEngine = data?.checks.some((check) =>
        (check.field === "engineUrl" || check.field === "localEngineToken") && check.source === "portal",
      ) ?? false
      const grants: string[] = []
      if (clearsStoredEngine) {
        const grant = await requireFreshAuth("engine:config_write")
        if (!grant) {
          setSubmitError("Fresh owner authorization is required to clear the stored engine URL or token.")
          return
        }
        grants.push(grant)
      }
      if (data?.requestedPermissions.includes(LEARNING_DELETE_PERMISSION)) {
        const grant = await requireFreshAuth("shadowcore:delete_permission")
        if (!grant) {
          setSubmitError("Fresh owner authorization is required to revoke the learning:delete permission.")
          return
        }
        grants.push(grant)
      }
      const headers: Record<string, string> = grants.length > 0 ? { [OWNER_REAUTH_HEADER]: grants.join(",") } : {}
      const report = await apiFetch<ShadowcoreConfigReport>("/api/shadowcore/config", { method: "DELETE", headers })
      await mutate(report, { revalidate: false })
      setValues({})
      setAllowLoopback(false)
      setPermissions(null)
      setSavedAt(new Date().toISOString())
      onSaved?.()
    } catch (caught) {
      setSubmitError(caught instanceof Error ? caught.message : "The portal configuration could not be cleared.")
    } finally {
      setClearing(false)
    }
  }

  async function copyPublicKey() {
    if (!data?.publicKeyPem) return
    try {
      await navigator.clipboard.writeText(data.publicKeyPem)
      setCopied(true)
      setTimeout(() => setCopied(false), 2_000)
    } catch {
      // Clipboard access can be denied by the browser; the key stays visible for manual copying.
    }
  }

  return (
    <>
    <Panel
      title="SHADOWCORE activation"
      description="Validated against the live SHADOWCORE contract. Values saved here are encrypted server-side (AES-256-GCM) and are never returned to the browser."
    >
      {isLoading ? <p className="text-sm text-muted">Validating SHADOWCORE configuration…</p> : null}
      {error ? <ErrorNote>Configuration status failed: {error instanceof Error ? error.message : "unknown error"}</ErrorNote> : null}
      {data ? (
        <div className="flex flex-col gap-5">
          {checklist ? (
            <section aria-labelledby="shadowcore-activation-checklist-heading" className="rounded-xl border border-line bg-surface-raised/40 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 id="shadowcore-activation-checklist-heading" className="text-sm font-semibold text-foreground">Activation checklist</h3>
                  <p className="mt-0.5 text-[11px] leading-4 text-muted">
                    Nine steps from key configuration to a verified, synchronized service identity. SHADOWCORE-facing steps stay unverified until a real signed probe succeeds.
                  </p>
                </div>
                <StatusBadge tone={checklist.readyForActivation ? "ok" : checklist.complete === 0 ? "neutral" : "warn"}>
                  {checklist.complete} / {checklist.total} complete
                </StatusBadge>
              </div>
              <ol className="mt-3 flex flex-col gap-1.5">
                {checklist.items.map((item) => {
                  const state = CHECKLIST_STATE[item.state]
                  return (
                    <li key={item.id} className="rounded-xl border border-line px-3 py-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="text-xs font-medium text-foreground">{item.label}</p>
                        <StatusBadge tone={state.tone}>{state.label}</StatusBadge>
                      </div>
                      <p className="mt-1 text-[11px] leading-4 text-muted">{item.detail}</p>
                      {item.verifiedBy ? (
                        <p className="mt-0.5 font-mono text-[10px] text-muted/80">verified by: {VERIFIED_BY_LABEL[item.verifiedBy]}</p>
                      ) : null}
                    </li>
                  )
                })}
              </ol>
            </section>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex items-center justify-between gap-3 rounded-xl border border-line bg-surface-raised/50 px-3 py-2.5">
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">Signed service channel</p>
                <p className="mt-0.5 text-xs text-muted">SHADOWCORE_ORIGIN + service key ID + Ed25519 private key</p>
              </div>
              <StatusBadge tone={data.serviceChannel.configured ? "ok" : data.serviceChannel.anyPresent ? "danger" : "warn"}>
                {data.serviceChannel.configured ? "Configured" : data.serviceChannel.anyPresent ? "Incomplete" : "Not configured"}
              </StatusBadge>
            </div>
            <div className="flex items-center justify-between gap-3 rounded-xl border border-line bg-surface-raised/50 px-3 py-2.5">
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">FX1 device credential (BRAIN / MIND)</p>
                <p className="mt-0.5 text-xs text-muted">FX1_DEVICE_ID + FX1_DEVICE_TOKEN</p>
              </div>
              <StatusBadge tone={data.deviceCredential.valid ? "ok" : data.deviceCredential.anyPresent ? "danger" : "warn"}>
                {data.deviceCredential.valid ? "Configured" : data.deviceCredential.anyPresent ? "Incomplete" : "Not configured"}
              </StatusBadge>
            </div>
          </div>

          <ul className="flex flex-col gap-1.5">
            {data.checks.map((check) => {
              const state = stateFor(check)
              return (
                <li key={check.field} className="rounded-xl border border-line px-3 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-foreground">{check.label}</p>
                      <p className="font-mono text-[10px] text-muted">{check.envName} · {SOURCE_LABEL[check.source]}</p>
                    </div>
                    <StatusBadge tone={state.tone}>{state.label}</StatusBadge>
                  </div>
                  {check.issue ? <p className="mt-1.5 text-[11px] leading-4 text-danger">{check.issue}</p> : null}
                  <p className="mt-1 text-[11px] leading-4 text-muted">{check.formatHint}</p>
                  <p className="mt-0.5 text-[11px] leading-4 text-muted/80">{check.usedFor}</p>
                </li>
              )
            })}
          </ul>

          {data.publicKeyPem ? (
            <div className="rounded-xl border border-line bg-surface-raised/40 p-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex items-start gap-2">
                  <KeyRound className="mt-0.5 size-4 shrink-0 text-accent" aria-hidden="true" />
                  <div>
                    <p className="text-xs font-semibold text-foreground">Public key to provision in SHADOWCORE</p>
                    <p className="mt-0.5 break-all font-mono text-[10px] text-muted">{data.publicKeyFingerprint}</p>
                  </div>
                </div>
                <button type="button" onClick={() => void copyPublicKey()} className={secondaryButtonClass}>
                  {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />} {copied ? "Copied" : "Copy PEM"}
                </button>
              </div>
              <pre className="fx-scroll mt-2 overflow-x-auto rounded-lg border border-line bg-background p-3 font-mono text-[10px] leading-4 text-accent-strong">
                {data.publicKeyPem}
              </pre>
              <p className="mt-2 text-[11px] leading-4 text-muted">
                Send this public key to a SHADOWCORE administrator. The matching private key stays on the WHITE HACKER server.
              </p>
            </div>
          ) : null}

          <form
            className="flex flex-col gap-4 rounded-xl border border-line bg-surface-raised/40 p-4"
            onSubmit={(event) => {
              event.preventDefault()
              void save()
            }}
          >
            <div>
              <h3 className="text-sm font-semibold text-foreground">Configure from the portal</h3>
              <p className="mt-1 text-[11px] leading-5 text-muted">
                Environment variables always win. Values entered here fill only what the environment leaves empty and are stored encrypted in the workstation database.
                {data.portalStore.available
                  ? " Leave a secret field blank to keep the value already stored."
                  : data.portalStore.reason === "session_secret_missing"
                    ? " The portal store is unavailable because FX1_SESSION_SECRET is not configured."
                    : " The portal store is currently unavailable."}
              </p>
            </div>
            {!data.portalStore.available ? (
              <Notice tone="warn">
                Portal saving is disabled. Configure the server environment variables instead, then run a probe.
              </Notice>
            ) : null}

            <div className="grid gap-4 md:grid-cols-2">
              {FORM_FIELDS.map((entry) => {
                const check = checkFor(entry.field)
                const fromEnvironment = check?.source === "environment"
                const id = `shadowcore-config-${entry.field}`
                return (
                  <div key={entry.field} className={entry.kind === "pem" ? "md:col-span-2" : ""}>
                    <label htmlFor={id} className="block text-xs font-medium text-foreground">
                      {entry.label}
                      {check?.required ? <span className="text-danger"> *</span> : null}
                    </label>
                    {entry.kind === "pem" ? (
                      <textarea
                        id={id}
                        name={entry.field}
                        rows={3}
                        spellCheck={false}
                        autoComplete="off"
                        value={values[entry.field] ?? ""}
                        onChange={(event) => updateValue(entry.field, event.target.value)}
                        placeholder={fromEnvironment ? "Set by the environment — environment wins" : check?.source === "portal" ? "Stored — leave blank to keep" : entry.placeholder}
                        className={`${inputClass} mt-1.5 font-mono text-[11px]`}
                      />
                    ) : (
                      <input
                        id={id}
                        name={entry.field}
                        type={entry.kind === "password" ? "password" : "text"}
                        spellCheck={false}
                        autoComplete={entry.kind === "password" ? "new-password" : "off"}
                        value={values[entry.field] ?? ""}
                        onChange={(event) => updateValue(entry.field, event.target.value)}
                        placeholder={fromEnvironment ? "Set by the environment — environment wins" : check?.source === "portal" ? "Stored — leave blank to keep" : entry.placeholder}
                        className={`${inputClass} mt-1.5`}
                      />
                    )}
                    {check?.issue ? (
                      <p className="mt-1 text-[11px] leading-4 text-danger">{check.issue}</p>
                    ) : (
                      <p className="mt-1 text-[11px] leading-4 text-muted">{check?.formatHint}</p>
                    )}
                  </div>
                )
              })}
            </div>

            <fieldset className="rounded-xl border border-line px-3 py-2.5">
              <legend className="px-1 text-xs font-medium text-foreground">Loopback development opt-in</legend>
              <label className="flex items-start gap-2 text-[11px] leading-5 text-muted">
                <input
                  type="checkbox"
                  checked={allowLoopback}
                  onChange={(event) => setAllowLoopback(event.target.checked)}
                  className="mt-0.5 size-3.5 accent-current"
                />
                <span>
                  Allow a loopback SHADOWCORE HTTP origin (SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV=true). Effective only when NODE_ENV=development.
                </span>
              </label>
            </fieldset>

            <fieldset className="rounded-xl border border-line px-3 py-2.5">
              <legend className="px-1 text-xs font-medium text-foreground">Requested owner permissions</legend>
              <p className="mb-2 text-[11px] leading-4 text-muted">
                The service key receives these permissions from SHADOWCORE at provisioning time. A probe reports any requested scope that HEART does not grant. Read, write and review scopes never imply delete.
              </p>
              <div className="grid gap-2 sm:grid-cols-2">
                {data.requestablePermissions.map((permission) => {
                  const checked = selectedPermissions.includes(permission)
                  const descriptor = data.permissionCatalog.find((entry) => entry.id === permission)
                  return (
                    <label key={permission} className="flex items-start gap-2 text-[11px] text-foreground">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(event) => {
                          const next = event.target.checked
                            ? [...selectedPermissions, permission]
                            : selectedPermissions.filter((entry) => entry !== permission)
                          setPermissions(next)
                          setSavedAt(null)
                        }}
                        className="mt-0.5 size-3.5 shrink-0 accent-current"
                      />
                      <span className="min-w-0">
                        <span className="block font-mono text-[11px] text-foreground">{permission}</span>
                        {descriptor ? (
                          <span className="block text-[10px] leading-4 text-muted">
                            {ACCESS_LABEL[descriptor.access]} · {descriptor.label} — {descriptor.description}
                          </span>
                        ) : null}
                      </span>
                    </label>
                  )
                })}
              </div>

              {data.explicitOnlyPermissions.map((permission) => {
                const descriptor = data.permissionCatalog.find((entry) => entry.id === permission)
                const checked = selectedPermissions.includes(permission)
                return (
                  <div key={permission} className="mt-3 rounded-xl border border-warn/30 bg-warn/[0.06] px-3 py-2.5">
                    <label className="flex items-start gap-2 text-[11px] text-foreground">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(event) => {
                          const next = event.target.checked
                            ? [...selectedPermissions, permission]
                            : selectedPermissions.filter((entry) => entry !== permission)
                          setPermissions(next)
                          setSavedAt(null)
                        }}
                        className="mt-0.5 size-3.5 shrink-0 accent-current"
                      />
                      <span className="min-w-0">
                        <span className="block font-mono text-[11px] font-semibold text-foreground">
                          {permission} <span className="font-sans text-[10px] font-medium uppercase tracking-[0.14em] text-warn">explicit opt-in · irreversible</span>
                        </span>
                        <span className="mt-0.5 block text-[10px] leading-4 text-muted">
                          {descriptor?.description ?? "Irreversibly deletes MIND learning records. Never granted by default."}
                        </span>
                      </span>
                    </label>
                    <p className="mt-1.5 text-[10px] leading-4 text-muted">
                      {checked
                        ? "Enabling learning:delete requires fresh owner authorization when saved and is audited. SHADOWCORE only grants it when the service key is provisioned with this permission; existing keys do not inherit it."
                        : "Off by default. learning:review does not authorize deletion and no other permission is promoted to delete."}
                    </p>
                  </div>
                )
              })}
            </fieldset>

            {submitError ? <ErrorNote>{submitError}</ErrorNote> : null}
            {savedAt ? (
              <Notice tone="ok">Configuration saved to the encrypted portal store at {formatDate(savedAt)}. Run a probe to verify the connection.</Notice>
            ) : null}

            <div className="flex flex-wrap items-center gap-3">
              <button type="submit" disabled={saving || clearing || !data.portalStore.available} className={primaryButtonClass}>
                <Save className="size-4" aria-hidden="true" /> {saving ? "Saving…" : "Save configuration"}
              </button>
              {data.portalStore.configured ? (
                <button
                  type="button"
                  onClick={() => void clearPortal()}
                  disabled={saving || clearing}
                  className={secondaryButtonClass}
                >
                  <Trash2 className="size-4" aria-hidden="true" /> {clearing ? "Clearing…" : "Clear portal configuration"}
                </button>
              ) : null}
              <span className="text-[11px] text-muted">
                {data.portalStore.configured
                  ? `Last saved ${data.portalStore.updatedAt ? formatDate(data.portalStore.updatedAt) : ""}${data.portalStore.updatedBy ? ` by ${data.portalStore.updatedBy}` : ""}`
                  : "No portal-saved values yet."}
              </span>
            </div>
          </form>

          <div>
            <h3 className="text-sm font-semibold text-foreground">Exact activation steps</h3>
            <ol className="mt-2 flex flex-col gap-2">
              {data.activationSteps.map((step) => (
                <li key={step.title} className="rounded-xl border border-line px-3 py-2.5">
                  <p className="text-xs font-medium text-foreground">{step.title}</p>
                  <p className="mt-1 text-[11px] leading-5 text-muted">{step.detail}</p>
                </li>
              ))}
            </ol>
          </div>
        </div>
      ) : null}
    </Panel>
    {freshAuthDialog}
    </>
  )
}
