import { NextRequest, NextResponse } from "next/server.js"
import { diagnoseShadowcore } from "../../../../lib/shadowcore-client.ts"
import { describeOwnerIdentityMapping } from "../../../../lib/fx1-account.ts"
import { OWNER_SESSION_ASSERTION_VERSION, OWNER_SESSION_REVOCATION_PATH } from "../../../../lib/owner-session-assertion.ts"
import {
  listShadowcoreRevocationStatuses,
  propagateShadowcoreRevocations,
  summarizeShadowcoreRevocations,
} from "../../../../lib/shadowcore-revocations.ts"
import { isSameOrigin, json, requireOwner } from "../../../../lib/api-helpers.ts"
import { listShadowcoreProbes, recordAuditEvent, recordShadowcoreProbe } from "../../../../lib/workstation-store.ts"
import { buildShadowcoreActivationChecklist } from "../../../../lib/shadowcore-activation.ts"

const INTEGRATION_VERSION = "FX1-SERVICE-REQUEST-V1"

// Compared against SHADOWCORE branch feature/shared-ai-engine-white-hacker @ 5be026f.
const CAPABILITIES = [
  { id: "service_identity", label: "HEART service validation", endpoint: "GET /api/integrations/white-hacker/v1/auth/verify", permission: "service:verify", exposed: true, note: "Verifies the signed WHITE HACKER service identity and effective permissions before any privileged call." },
  { id: "service_status", label: "Service availability", endpoint: "GET /api/integrations/white-hacker/v1/status", permission: "service:status:read", exposed: true, note: "Returns API process availability (not provider availability) plus a freshness-checked timestamp." },
  { id: "capabilities", label: "Declared capabilities", endpoint: "GET /api/integrations/white-hacker/v1/capabilities", permission: "service:status:read", exposed: true, note: "Reports the shared-engine capabilities SHADOWCORE declares and the modules it explicitly marks unavailable. Not a provider live probe." },
  { id: "learning_status", label: "MIND learning storage", endpoint: "GET /api/integrations/white-hacker/v1/learning/status", permission: "service:status:read", exposed: true, note: "Reports the governed learning storage state." },
  { id: "brain_query", label: "BRAIN reasoning", endpoint: "POST /api/integrations/white-hacker/v1/brain/query", permission: "brain:query", exposed: true, note: "Requires this deployment to be enrolled as an FX1 device (FX1_DEVICE_ID / FX1_DEVICE_TOKEN). Single JSON response; no streaming." },
  { id: "learning_read", label: "Approved knowledge retrieval", endpoint: "POST /api/integrations/white-hacker/v1/learning/read", permission: "learning:read", exposed: true, note: "Requires device credentials." },
  { id: "learning_review", label: "Learning record review", endpoint: "POST /api/integrations/white-hacker/v1/learning/records/:recordId/review", permission: "learning:review", exposed: true, note: "Approves or rejects proposed records. Never authorizes deletion." },
  { id: "learning_delete", label: "Irreversible learning record deletion (SHADOWCORE PR #15)", endpoint: "POST /api/integrations/white-hacker/v1/learning/records/:recordId/delete", permission: "learning:delete", exposed: false, note: "Requires the explicit learning:delete service permission AND a HEART owner assertion scoped to learning:delete. Never granted by default, never inferred from learning:review, and existing keys do not inherit it. SHADOWCORE PR #15 (not yet merged) implements this route; WHITE HACKER fails closed when it is absent." },
  { id: "device_enrollment", label: "Service-side device enrollment", endpoint: "POST /api/integrations/white-hacker/v1/learning/devices/register", permission: "devices:manage", exposed: false, note: "SHADOWCORE answers 403: independent account approval is required, so enrollment cannot be automated from WHITE HACKER." },
  { id: "owner_session_assertion", label: "Signed owner-session assertion", endpoint: "X-FX1-Owner-Assertion (FX1-OWNER-SESSION-V1)", permission: "owner scope", exposed: false, note: "Issued per signed request (short-lived, nonce-bound) after HEART verification. SHADOWCORE 5be026f does not consume the assertion yet; see docs/OWNER_SESSION_HEART_CONTRACT.md." },
  { id: "owner_session_revocation", label: "Owner-session revocation propagation", endpoint: `POST ${OWNER_SESSION_REVOCATION_PATH}`, permission: "owner:session:revoke", exposed: false, note: "Queued durably in WHITE HACKER. SHADOWCORE 5be026f does not expose this contract endpoint, so revocations stay pending until it is deployed." },
  { id: "command_centre", label: "Command Centre adapter (SHADOWCORE PR #14 contract)", endpoint: "POST /api/integrations/white-hacker/v1/command-centre/status + /commands", permission: "devices:read (status also needs service:status:read)", exposed: false, note: "Aligned with the SHADOWCORE PR #14 explicit FX1-COMMAND-CENTRE-V1 envelope (commit 7182221) with one permitted command (verify-device). WHITE HACKER transmits the selected targetDeviceId; SHADOWCORE HEART independently verifies the target binding and echoes commandId/verified/outcome. Verified against source-aligned fixtures, not a live staging backend. The adapter remains disabled by default (SHADOWCORE_COMMAND_CENTRE_ENABLED) and never claims physical device connectivity." },
  { id: "subsystem_health", label: "Per-organ health", endpoint: "GET /api/health", permission: "operator session", exposed: false, note: "Operator-only endpoint; not exposed to signed service requests." },
  { id: "vision_audio", label: "EYES / EARS / MOUTH service endpoints", endpoint: "(none)", permission: "—", exposed: false, note: "SHADOWCORE lists vision-api and audio-api as unavailable. EAR/MOUTH run in the browser (Web Speech) and EYES uses local device capture; none use SHADOWCORE." },
] as const

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response

  const revocationFlush = await propagateShadowcoreRevocations().catch(() => null)
  const revocationSummary = await summarizeShadowcoreRevocations()
  const revocationRecords = await listShadowcoreRevocationStatuses(25)
  const startedAt = Date.now()
  const diagnostics = await diagnoseShadowcore()
  const durationMs = Date.now() - startedAt
  const activationChecklist = buildShadowcoreActivationChecklist({
    checks: diagnostics.configurationChecks,
    publicKeyFingerprint: diagnostics.publicKeyFingerprint,
    deviceCredential: {
      configured: diagnostics.deviceCredential.configured,
      valid: diagnostics.deviceCredential.valid,
      anyPresent: diagnostics.deviceCredential.deviceIdPresent || diagnostics.deviceCredential.tokenPresent,
    },
    diagnostics,
    revocations: revocationSummary,
  })

  let history: Awaited<ReturnType<typeof listShadowcoreProbes>> = []
  let recorded = false
  try {
    await recordShadowcoreProbe({
      state: diagnostics.overall,
      verifyState: diagnostics.verify.state,
      statusState: diagnostics.status.state,
      learningState: diagnostics.learning.state,
      durationMs,
      detail: { originHost: diagnostics.configuration.originHost },
    })
    await recordAuditEvent({
      actor: auth.owner.email,
      category: "shadowcore",
      action: "diagnostics_probe",
      target: "connection",
      outcome: diagnostics.overall,
      detail: { verify: diagnostics.verify.state, status: diagnostics.status.state, durationMs },
    })
    history = await listShadowcoreProbes(8)
    recorded = true
  } catch {
    // Diagnostics still return the live probe when history persistence is unavailable.
  }

  return NextResponse.json({
    ...diagnostics,
    checkedAt: new Date().toISOString(),
    durationMs,
    recorded,
    history,
    integrationVersion: INTEGRATION_VERSION,
    deviceCredentialsConfigured: diagnostics.deviceCredential.configured,
    activationChecklist,
    contractCapabilities: CAPABILITIES,
    ownerAuthorization: {
      assertionVersion: OWNER_SESSION_ASSERTION_VERSION,
      heartVerification: diagnostics.verify.state,
      identityMapping: describeOwnerIdentityMapping(),
      revocations: revocationSummary,
      revocationRecords,
      lastRevocationFlush: revocationFlush
        ? {
            state: revocationFlush.state,
            attempted: revocationFlush.attempted,
            deliveredThisRun: revocationFlush.deliveredThisRun,
          }
        : { state: "store_unavailable", attempted: 0, deliveredThisRun: 0 },
    },
  }, { headers: { "Cache-Control": "no-store" } })
}
