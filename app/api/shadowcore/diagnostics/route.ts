import { NextRequest, NextResponse } from "next/server.js"
import { diagnoseShadowcore } from "../../../../lib/shadowcore-client.ts"
import { describeOwnerIdentityMapping } from "../../../../lib/fx1-account.ts"
import { OWNER_SESSION_ASSERTION_VERSION, OWNER_SESSION_REVOCATION_PATH } from "../../../../lib/owner-session-assertion.ts"
import { propagateShadowcoreRevocations, summarizeShadowcoreRevocations } from "../../../../lib/shadowcore-revocations.ts"
import { isSameOrigin, json, requireOwner } from "../../../../lib/api-helpers.ts"
import { listShadowcoreProbes, recordAuditEvent, recordShadowcoreProbe } from "../../../../lib/workstation-store.ts"

const INTEGRATION_VERSION = "FX1-SERVICE-REQUEST-V1"

const CAPABILITIES = [
  { id: "service_identity", label: "HEART service validation", endpoint: "GET /api/integrations/white-hacker/v1/auth/verify", permission: "service:verify", exposed: true, note: "Verifies the signed WHITE HACKER service identity before any privileged call." },
  { id: "service_status", label: "Service availability", endpoint: "GET /api/integrations/white-hacker/v1/status", permission: "service:status:read", exposed: true, note: "Returns availability and a timestamp checked for freshness." },
  { id: "learning_status", label: "MIND learning storage", endpoint: "GET /api/integrations/white-hacker/v1/learning/status", permission: "service:status:read", exposed: true, note: "Reports the governed learning storage state." },
  { id: "brain_query", label: "BRAIN reasoning", endpoint: "POST /api/integrations/white-hacker/v1/brain/query", permission: "brain:query", exposed: true, note: "Requires this deployment to be enrolled as an FX1 device (FX1_DEVICE_ID / FX1_DEVICE_TOKEN)." },
  { id: "learning_read", label: "Approved knowledge retrieval", endpoint: "POST /api/integrations/white-hacker/v1/learning/read", permission: "learning:read", exposed: true, note: "Requires device credentials." },
  { id: "device_enrollment", label: "Service-side device enrollment", endpoint: "POST /api/integrations/white-hacker/v1/learning/devices/register", permission: "devices:manage", exposed: false, note: "SHADOWCORE denies service-initiated enrollment (independent account approval required)." },
  { id: "owner_session_assertion", label: "Signed owner-session assertion", endpoint: "X-FX1-Owner-Assertion (FX1-OWNER-SESSION-V1)", permission: "owner scope", exposed: true, note: "Issued per signed request (short-lived, nonce-bound) after HEART verification; SHADOWCORE HEART enforcement requires the contract extension in docs/OWNER_SESSION_HEART_CONTRACT.md." },
  { id: "owner_session_revocation", label: "Owner-session revocation propagation", endpoint: `POST ${OWNER_SESSION_REVOCATION_PATH}`, permission: "owner:session:revoke", exposed: false, note: "Queued durably in WHITE HACKER. The current SHADOWCORE branch does not expose this contract endpoint yet." },
  { id: "subsystem_health", label: "Per-organ health", endpoint: "GET /api/health", permission: "operator session", exposed: false, note: "Operator-only endpoint; not exposed to signed service requests." },
] as const

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response

  const revocationFlush = await propagateShadowcoreRevocations().catch(() => null)
  const revocationSummary = await summarizeShadowcoreRevocations()
  const startedAt = Date.now()
  const diagnostics = await diagnoseShadowcore()
  const durationMs = Date.now() - startedAt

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
    deviceCredentialsConfigured: Boolean(process.env.FX1_DEVICE_ID?.trim() && process.env.FX1_DEVICE_TOKEN?.trim()),
    capabilities: CAPABILITIES,
    ownerAuthorization: {
      assertionVersion: OWNER_SESSION_ASSERTION_VERSION,
      heartVerification: diagnostics.verify.state,
      identityMapping: describeOwnerIdentityMapping(),
      revocations: revocationSummary,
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
