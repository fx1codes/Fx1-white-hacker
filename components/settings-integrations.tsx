"use client"

import useSWR from "swr"
import { RefreshCw, ShieldCheck } from "lucide-react"
import { swrFetcher } from "@/lib/client-api"
import { ShadowcoreConfiguration, type ShadowcoreActivationChecklist, type ShadowcoreConfigCheck } from "@/components/shadowcore-configuration"
import { ErrorNote, KeyValue, Notice, Panel, StatusBadge, formatDate, formatRelative, primaryButtonClass, type Tone } from "@/components/ui/primitives"

type CheckState = "verified" | "not_configured" | "configuration_error" | "authentication_failed" | "permission_denied" | "endpoint_missing" | "rate_limited" | "unavailable" | "rejected"

type DeclaredCapabilities = {
  state: CheckState
  apiVersion: string | null
  engine: string | null
  conversation: { endpoint: string; streaming: boolean } | null
  reasoning: string[]
  providers: string[]
  memory: string[]
  unavailable: string[]
}

type RevocationRecord = {
  id: string
  subjectType: "owner_session" | "remembered_device" | "device"
  status: "pending" | "delivered" | "failed"
  attempts: number
  lastAttemptAt: string | null
  lastError: string | null
  revokedAt: string
  deliveredAt: string | null
}

type Diagnostics = {
  overall: string
  checkedAt: string
  durationMs: number
  recorded: boolean
  timingMs: number | null
  integrationVersion: string
  deviceCredentialsConfigured: boolean
  configuration: { origin: boolean; keyId: boolean; privateKey: boolean; originHost: string | null; localInsecureDevAllowed: boolean }
  configurationChecks: ShadowcoreConfigCheck[]
  publicKeyPem: string | null
  publicKeyFingerprint: string | null
  deviceCredential: { configured: boolean; valid: boolean; deviceIdPresent: boolean; tokenPresent: boolean }
  permissionCoverage: { requested: string[]; granted: string[] | null; missing: string[] | null }
  verify: { state: CheckState; permissions: string[] | null; keyIdMatches: boolean | null }
  status: { state: CheckState; checkedAt: string | null }
  learning: { state: CheckState; storage: string | null }
  capabilities: DeclaredCapabilities
  activationChecklist: ShadowcoreActivationChecklist
  contractCapabilities: ReadonlyArray<{ id: string; label: string; endpoint: string; permission: string; exposed: boolean; note: string }>
  history: Array<{ id: number; createdAt: string; state: string; verifyState: string | null; statusState: string | null; learningState: string | null; durationMs: number | null }>
  ownerAuthorization?: {
    assertionVersion: string
    heartVerification: string
    identityMapping: { accountId: string | null; accountSource: string; deviceConfigured: boolean }
    revocations: { total: number; pending: number; delivered: number; failed: number; lastError: string | null }
    revocationRecords: RevocationRecord[]
    lastRevocationFlush: { state: string; attempted: number; deliveredThisRun: number }
  }
}

type EnginePayload = { status?: string; version?: string; detail?: string; code?: string }

const revocationStatusTone: Record<RevocationRecord["status"], Tone> = {
  pending: "warn",
  delivered: "ok",
  failed: "danger",
}

const revocationSubjectLabel: Record<RevocationRecord["subjectType"], string> = {
  owner_session: "Owner session",
  remembered_device: "Remembered device",
  device: "Enrolled device",
}

type Deployment = {
  ownerAuth: { configured: boolean }
  database: { configured: boolean; operational: boolean }
  engine: { configured: boolean }
  deviceCredential: { configured: boolean }
}

const toneFor: Record<string, Tone> = {
  verified: "ok",
  stale: "warn",
  not_configured: "neutral",
  configuration_error: "danger",
  authentication_failed: "danger",
  permission_denied: "danger",
  endpoint_missing: "warn",
  rate_limited: "warn",
  unavailable: "warn",
  rejected: "danger",
}

const labelFor: Record<string, string> = {
  verified: "Verified",
  stale: "Stale",
  not_configured: "Not configured",
  configuration_error: "Configuration error",
  authentication_failed: "Authentication failed",
  permission_denied: "Permission denied",
  endpoint_missing: "Endpoint missing",
  rate_limited: "Rate limited",
  unavailable: "Unavailable",
  rejected: "Rejected",
}

export function SettingsIntegrations() {
  const { data, error, isLoading, mutate, isValidating } = useSWR<Diagnostics>("/api/shadowcore/diagnostics", swrFetcher)
  const { data: deployment } = useSWR<Deployment>("/api/overview", swrFetcher)
  const { data: engine, error: engineError } = useSWR<EnginePayload>("/api/engine/status", swrFetcher, { refreshInterval: 30_000 })
  const engineReady = engine?.status === "ready"

  async function runProbe() {
    await mutate()
  }

  const lastSuccess = data?.history.find((probe) => probe.state === "verified")
  const lastFailure = data?.history.find((probe) => probe.state !== "verified")

  return (
    <div className="flex flex-col gap-5">
      <Notice tone="accent">
        WHITE HACKER talks to SHADOWCORE over a signed server-to-server channel (FX1-SERVICE-REQUEST-V1, Ed25519). The browser never sees signing keys or service credentials. WHITE HACKER and SHADOWCORE stay separately hosted with separate databases; only the signed service API crosses the boundary.
      </Notice>

      <Panel
        title="SHADOWCORE connection portal"
        description="Live, read-only diagnostics of the signed service channel. No inference is triggered by a probe."
        actions={
          <button type="button" onClick={() => void runProbe()} disabled={isValidating} className={primaryButtonClass}>
            <RefreshCw className={`size-4 ${isValidating ? "animate-spin" : ""}`} /> {isValidating ? "Probing…" : "Run probe"}
          </button>
        }
      >
        {isLoading ? <p className="text-sm text-muted">Running signed diagnostics…</p> : null}
        {error ? <ErrorNote>Diagnostics failed: {error instanceof Error ? error.message : "unknown error"}</ErrorNote> : null}
        {data ? (
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-line bg-surface-raised/60 p-4">
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-muted">Overall connection state</p>
                <p className="mt-1 text-lg font-semibold text-foreground">{labelFor[data.overall] ?? data.overall}</p>
                <p className="mt-1 text-xs text-muted">Checked {formatDate(data.checkedAt)} · round trip {data.durationMs} ms · signature {data.timingMs !== null ? `${data.timingMs} ms` : "not timed"}</p>
              </div>
              <StatusBadge tone={toneFor[data.overall] ?? "neutral"}>{labelFor[data.overall] ?? data.overall}</StatusBadge>
            </div>

            <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <KeyValue label="HEART service validation"><StatusBadge tone={toneFor[data.verify.state] ?? "neutral"}>{labelFor[data.verify.state] ?? data.verify.state}</StatusBadge></KeyValue>
              <KeyValue label="Service status endpoint"><StatusBadge tone={toneFor[data.status.state] ?? "neutral"}>{labelFor[data.status.state] ?? data.status.state}</StatusBadge></KeyValue>
              <KeyValue label="MIND learning storage"><StatusBadge tone={toneFor[data.learning.state] ?? "neutral"}>{labelFor[data.learning.state] ?? data.learning.state}</StatusBadge></KeyValue>
              <KeyValue label="Integration version"><span className="font-mono text-xs">{data.integrationVersion}</span></KeyValue>
              <KeyValue label="Origin configured">{data.configuration.origin ? data.configuration.originHost ?? "set (invalid URL)" : "missing"}</KeyValue>
              <KeyValue label="Service key ID">{data.configuration.keyId ? "set" : "missing"}</KeyValue>
              <KeyValue label="Signing key (server only)">{data.configuration.privateKey ? "set" : "missing"}</KeyValue>
              <KeyValue label="Loopback development exception">{data.configuration.localInsecureDevAllowed ? "enabled (development)" : "disabled"}</KeyValue>
              <KeyValue label="Granted permissions">{data.verify.permissions && data.verify.permissions.length > 0 ? <span className="font-mono text-xs">{data.verify.permissions.join(", ")}</span> : "—"}</KeyValue>
              <KeyValue label="Status timestamp">{data.status.checkedAt ? formatDate(data.status.checkedAt) : "—"}</KeyValue>
              <KeyValue label="Learning storage">{data.learning.storage ?? "—"}</KeyValue>
              <KeyValue label="FX1 device credential">{data.deviceCredential?.valid ? "configured (valid format)" : data.deviceCredentialsConfigured ? "configured" : "not configured"}</KeyValue>
              <KeyValue label="Declared capabilities">
                {data.capabilities?.state === "verified"
                  ? `${data.capabilities.engine} · API ${data.capabilities.apiVersion}`
                  : labelFor[data.capabilities?.state ?? "not_configured"] ?? data.capabilities?.state}
              </KeyValue>
              <KeyValue label="Permission coverage">
                {data.permissionCoverage?.granted
                  ? `${data.permissionCoverage.granted.length} granted · ${data.permissionCoverage.missing?.length ?? 0} missing`
                  : "—"}
              </KeyValue>
              <KeyValue label="Owner assertion">{data.ownerAuthorization ? `${data.ownerAuthorization.assertionVersion} · mapping ${data.ownerAuthorization.identityMapping.accountSource}` : "—"}</KeyValue>
              <KeyValue label="Owner revocations">{data.ownerAuthorization ? `${data.ownerAuthorization.revocations.pending} pending · ${data.ownerAuthorization.revocations.delivered} delivered · ${data.ownerAuthorization.revocations.failed} failed` : "—"}</KeyValue>
            </dl>
            {data.capabilities?.state === "verified" ? (
              <p className="text-[11px] leading-5 text-muted">
                SHADOWCORE declares providers {data.capabilities.providers.join(", ") || "none"} · memory {data.capabilities.memory.join(", ") || "none"}
                {data.capabilities.conversation ? ` · conversation ${data.capabilities.conversation.endpoint} (streaming: ${data.capabilities.conversation.streaming ? "yes" : "no"})` : ""}.
                {" "}Unavailable through this contract: {data.capabilities.unavailable.join(", ") || "none declared"}. A verified capabilities response is a declaration, not a provider live probe.
              </p>
            ) : null}
            {data.permissionCoverage?.missing && data.permissionCoverage.missing.length > 0 ? (
              <Notice tone="warn">
                HEART does not grant the requested scopes: <span className="font-mono">{data.permissionCoverage.missing.join(", ")}</span>. Those calls will be denied until SHADOWCORE grants them.
              </Notice>
            ) : null}
            {data.ownerAuthorization ? (
              <p className="text-[11px] leading-5 text-muted">
                Owner assertions are signed per privileged request after HEART verification ({data.ownerAuthorization.heartVerification}). Revocation propagation flush: {data.ownerAuthorization.lastRevocationFlush.state} ({data.ownerAuthorization.lastRevocationFlush.deliveredThisRun} delivered this run).{data.ownerAuthorization.revocations.lastError ? ` Last queue error: ${data.ownerAuthorization.revocations.lastError}.` : ""}
              </p>
            ) : null}

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded-xl border border-line bg-surface-raised/50 p-3 text-xs leading-5 text-muted">
                <p className="font-semibold text-foreground">Last verified connection</p>
                <p className="mt-1">{lastSuccess ? `${formatDate(lastSuccess.createdAt)} (${formatRelative(lastSuccess.createdAt)})` : "No verified probe recorded yet."}</p>
              </div>
              <div className="rounded-xl border border-line bg-surface-raised/50 p-3 text-xs leading-5 text-muted">
                <p className="font-semibold text-foreground">Last non-verified probe</p>
                <p className="mt-1">{lastFailure ? `${labelFor[lastFailure.state] ?? lastFailure.state} · ${formatDate(lastFailure.createdAt)}` : data.overall === "verified" ? "None recorded." : "No probe has succeeded yet."}</p>
              </div>
            </div>

            {!data.recorded ? <Notice tone="warn">Probe history could not be written to the database. Live results above are still accurate.</Notice> : null}
          </div>
        ) : null}
      </Panel>

      <ShadowcoreConfiguration activationChecklist={data?.activationChecklist ?? null} onSaved={() => void mutate()} />

      <Panel
        title="Owner revocation outbox"
        description="Revocations are written locally first, then delivered to the SHADOWCORE contract endpoint. A record is marked delivered only after SHADOWCORE confirms receipt."
      >
        {data?.ownerAuthorization ? (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-muted">
              <span><strong className="text-foreground">{data.ownerAuthorization.revocations.pending}</strong> pending</span>
              <span><strong className="text-foreground">{data.ownerAuthorization.revocations.delivered}</strong> delivered</span>
              <span><strong className="text-foreground">{data.ownerAuthorization.revocations.failed}</strong> failed</span>
              <span>Last flush: {data.ownerAuthorization.lastRevocationFlush.state} ({data.ownerAuthorization.lastRevocationFlush.attempted} attempted, {data.ownerAuthorization.lastRevocationFlush.deliveredThisRun} delivered)</span>
            </div>
            {(data.ownerAuthorization.revocationRecords?.length ?? 0) === 0 ? (
              <p className="text-xs text-muted">No revocations have been queued.</p>
            ) : (
              <div className="fx-scroll overflow-x-auto">
                <table className="w-full min-w-[34rem] border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-line text-[10px] uppercase tracking-[0.16em] text-muted">
                      <th className="py-2 pr-3 font-semibold">Subject</th>
                      <th className="py-2 pr-3 font-semibold">Revoked at</th>
                      <th className="py-2 pr-3 font-semibold">Attempts</th>
                      <th className="py-2 pr-3 font-semibold">Last result</th>
                      <th className="py-2 font-semibold">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.ownerAuthorization.revocationRecords.map((record) => (
                      <tr key={record.id} className="border-b border-line/60 align-top">
                        <td className="py-2.5 pr-3 text-foreground">{revocationSubjectLabel[record.subjectType] ?? record.subjectType}</td>
                        <td className="py-2.5 pr-3 text-muted">{formatDate(record.revokedAt)}</td>
                        <td className="py-2.5 pr-3 text-muted">{record.attempts}</td>
                        <td className="py-2.5 pr-3 font-mono text-[10px] text-muted">{record.lastError ?? (record.deliveredAt ? `delivered ${formatDate(record.deliveredAt)}` : "not attempted")}</td>
                        <td className="py-2.5">
                          <StatusBadge tone={revocationStatusTone[record.status] ?? "neutral"}>{record.status}</StatusBadge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="text-[11px] leading-5 text-muted">
              SHADOWCORE 5be026f exposes no owner-session revocation endpoint, so owner-session and remembered-device revocations remain queued (pending). The deployment device endpoint /learning/devices/revoke targets SHADOWCORE account devices, not WHITE HACKER local devices, so it is not used for these records. No revocation is discarded or reactivated.
            </p>
          </div>
        ) : (
          <p className="text-xs text-muted">Revocation status is unavailable until diagnostics load.</p>
        )}
      </Panel>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <Panel title="Signed integration contract" description="Endpoints exposed by SHADOWCORE to the white-hacker service identity.">
          <div className="fx-scroll overflow-x-auto">
            <table className="w-full min-w-[36rem] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-line text-[10px] uppercase tracking-[0.16em] text-muted">
                  <th className="py-2 pr-3 font-semibold">Capability</th>
                  <th className="py-2 pr-3 font-semibold">Endpoint</th>
                  <th className="py-2 pr-3 font-semibold">Permission</th>
                  <th className="py-2 font-semibold">Service access</th>
                </tr>
              </thead>
              <tbody>
                {data?.contractCapabilities.map((capability) => (
                  <tr key={capability.id} className="border-b border-line/60 align-top">
                    <td className="py-3 pr-3">
                      <p className="font-medium text-foreground">{capability.label}</p>
                      <p className="mt-1 text-[11px] leading-4 text-muted">{capability.note}</p>
                    </td>
                    <td className="py-3 pr-3 font-mono text-[10px] text-accent-strong">{capability.endpoint}</td>
                    <td className="py-3 pr-3 font-mono text-[10px] text-muted">{capability.permission}</td>
                    <td className="py-3">
                      <StatusBadge tone={capability.exposed ? "ok" : "neutral"}>{capability.exposed ? "Exposed" : "Not exposed"}</StatusBadge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-4 text-[11px] leading-5 text-muted">
            Per-organ health (HEART, BRAIN, MIND, EYES, EARS, MOUTH, SENTINEL) is served by SHADOWCORE&apos;s operator-only /api/health endpoint and is intentionally not reachable through the signed service channel. WHITE HACKER therefore reports only what it can verify.
          </p>
        </Panel>

        <div className="flex flex-col gap-5">
          <Panel title="Local Python engine" description="Optional local defensive service. Not required for the SHADOWCORE connection.">
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-sm font-medium text-foreground">{engineReady ? `Ready · v${engine?.version ?? "?"}` : "Unavailable"}</p>
                <p className="mt-1 text-[11px] leading-5 text-muted">
                  {engineReady
                    ? "Authenticated health check succeeded on the configured engine origin."
                    : engineError instanceof Error
                      ? engineError.message
                      : "Checking the engine health endpoint…"}
                </p>
              </div>
              <StatusBadge tone={engineReady ? "ok" : engineError ? "warn" : "neutral"}>{engineReady ? "Ready" : "Unavailable"}</StatusBadge>
            </div>
            <p className="mt-3 text-[11px] leading-5 text-muted">
              The engine binds to 127.0.0.1:8765 and cannot run inside the Vercel serverless runtime. On a persistent host run <span className="font-mono">python -m engine</span> with FX1_LOCAL_API_TOKEN, then set FX1_ENGINE_URL (or enter both values in the activation checklist above). Vercel deployments report &quot;external runtime required&quot; instead of simulating availability.
            </p>
          </Panel>

          <Panel title="This deployment">
            <dl className="grid gap-3 text-xs">
              <div className="flex items-center justify-between gap-2"><dt className="text-muted">Owner sign-in</dt><dd><StatusBadge tone={deployment?.ownerAuth.configured ? "ok" : "warn"}>{deployment?.ownerAuth.configured ? "Configured" : "Unavailable"}</StatusBadge></dd></div>
              <div className="flex items-center justify-between gap-2"><dt className="text-muted">Workstation database</dt><dd><StatusBadge tone={deployment?.database.operational ? "ok" : "warn"}>{deployment?.database.operational ? "Operational" : "Unavailable"}</StatusBadge></dd></div>
              <div className="flex items-center justify-between gap-2"><dt className="text-muted">Local engine token</dt><dd><StatusBadge tone={deployment?.engine.configured ? "ok" : "neutral"}>{deployment?.engine.configured ? "Set" : "Missing"}</StatusBadge></dd></div>
            </dl>
          </Panel>

          <Panel title="Recent probes">
            {(data?.history.length ?? 0) === 0 ? <p className="text-xs text-muted">No probes stored yet.</p> : (
              <ul className="flex flex-col gap-1.5 text-xs">
                {data?.history.map((probe) => (
                  <li key={probe.id} className="flex items-center justify-between gap-2 rounded-lg border border-line px-3 py-1.5">
                    <span className="font-mono text-[11px] text-muted">{formatDate(probe.createdAt)}</span>
                    <span className="flex items-center gap-2">
                      {probe.durationMs !== null ? <span className="font-mono text-[10px] text-muted">{probe.durationMs} ms</span> : null}
                      <StatusBadge tone={toneFor[probe.state] ?? "neutral"}>{labelFor[probe.state] ?? probe.state}</StatusBadge>
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title="Secure hosting model">
            <div className="flex items-start gap-3 text-xs leading-5 text-muted">
              <ShieldCheck className="mt-0.5 size-4 shrink-0 text-accent" aria-hidden="true" />
              <p>
                Deploy WHITE HACKER and SHADOWCORE as separate projects. Expose only SHADOWCORE&apos;s HTTPS origin to WHITE HACKER, keep the signing key in WHITE HACKER&apos;s server runtime, and keep SHADOWCORE&apos;s data directory private. No shared database and no shared session cookie are required.
              </p>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  )
}
