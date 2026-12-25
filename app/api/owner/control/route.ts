import { NextRequest } from "next/server.js"
import { isSameOrigin, json, requireOwner } from "../../../../lib/api-helpers.ts"
import { listAuthEvents, type AuthEventRecord } from "../../../../lib/admin-auth-store.ts"
import { getAdminSessionDetails, getAdminSessionToken } from "../../../../lib/admin-session.ts"
import { deriveConnectionState } from "../../../../lib/device-contract.ts"
import { describeRestrictedCommandPolicy } from "../../../../lib/device-agent-policy.ts"
import {
  describeEcosystemTargets,
  deriveEcosystemReadiness,
  type EcosystemReadinessEntry,
} from "../../../../lib/device-ecosystem.ts"
import { describeOwnerIdentityMapping } from "../../../../lib/fx1-account.ts"
import {
  OWNER_PROOF_CHAIN,
  describePrincipalClassifications,
  recognizeOwner,
} from "../../../../lib/owner-identity.ts"
import {
  OWNER_FRESH_AUTH_PURPOSES,
  OWNER_FRESH_AUTH_TTL_SECONDS,
  SENSITIVE_OWNER_OPERATIONS,
} from "../../../../lib/owner-fresh-auth-shared.ts"
import { describeShadowcoreConfiguration, fetchShadowcoreStatus } from "../../../../lib/shadowcore-client.ts"
import {
  DEVICE_CHAIN_ORDER,
  DEVICE_CHAIN_STEP_LABELS,
  DEVICE_SHADOWCORE_CAPABILITIES,
  DEVICE_SHADOWCORE_CAPABILITY_IDS,
} from "../../../../lib/shadowcore-device-chain.ts"
import { summarizeShadowcoreRevocations } from "../../../../lib/shadowcore-revocations.ts"
import {
  listAuditEvents,
  listDevices,
  listShadowcoreProbes,
  type AuditEvent,
  type DeviceRecord,
  type ShadowcoreProbeRecord,
} from "../../../../lib/workstation-store.ts"

function inspectionHeadline(device: DeviceRecord): string | null {
  if (!device.inspection) return null
  const parts = [device.inspection.manufacturer, device.inspection.model, device.inspection.osVersion].filter(Boolean)
  return parts.length > 0 ? parts.join(" · ") : device.inspection.platform
}

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response

  const session = await getAdminSessionDetails(getAdminSessionToken(request))
  const recognition = recognizeOwner({
    session: session
      ? { email: session.email, reference: session.reference, expiresAt: session.expiresAt, deviceId: session.deviceId }
      : null,
  })

  let storeAvailable = true
  let deviceList: DeviceRecord[] = []
  let auditEvents: AuditEvent[] = []
  let authEvents: AuthEventRecord[] = []
  let probes: ShadowcoreProbeRecord[] = []

  const [devicesResult, auditResult, authEventsResult, probesResult] = await Promise.allSettled([
    listDevices(auth.owner.email),
    listAuditEvents({ limit: 25 }),
    listAuthEvents(25),
    listShadowcoreProbes(4),
  ])
  if (devicesResult.status === "fulfilled") deviceList = devicesResult.value
  else storeAvailable = false
  if (auditResult.status === "fulfilled") auditEvents = auditResult.value
  if (authEventsResult.status === "fulfilled") authEvents = authEventsResult.value
  if (probesResult.status === "fulfilled") probes = probesResult.value

  const ecosystem = deriveEcosystemReadiness(
    deviceList.map((device) => ({
      id: device.id,
      name: device.name,
      platform: device.platform,
      platformDetail: device.platformDetail,
      status: device.status,
      permissionProfile: device.permissionProfile,
      lastSeenAt: device.lastSeenAt,
      registeredAt: device.registeredAt,
      platformVerified: device.platformVerified,
      ownerEmail: device.ownerEmail,
    })),
  )
  const targetByDevice = new Map<string, string>()
  for (const entry of ecosystem.entries) {
    if (entry.deviceId) targetByDevice.set(entry.deviceId, entry.targetId)
  }

  const devices = deviceList.map((device) => ({
    id: device.id,
    name: device.name,
    platform: device.platform,
    platformDetail: device.platformDetail,
    osVersion: device.osVersion,
    status: device.status,
    permissionProfile: device.permissionProfile,
    authorizationSource: device.authorizationSource,
    heartAuthorization: device.heartAuthorization,
    connection: deriveConnectionState(device),
    registeredAt: device.registeredAt,
    pairedAt: device.pairedAt,
    authorizedAt: device.authorizedAt,
    lastSeenAt: device.lastSeenAt,
    revokedAt: device.revokedAt,
    heartbeatCount: device.heartbeatCount,
    companionVersion: device.companionVersion,
    hasCredential: device.hasCredential,
    credentialExpiresAt: device.credentialExpiresAt,
    platformVerified: device.platformVerified,
    platformFamily: device.platformFamily,
    keyStorage: device.keyStorage,
    capabilities: device.capabilities,
    inspectionHeadline: inspectionHeadline(device),
    pairingExpiresAt: device.pairing?.pending ? device.pairing.expiresAt : null,
    ecosystemTargetId: targetByDevice.get(device.id) ?? null,
  }))

  const pendingApprovals = devices
    .filter((device) => device.status === "awaiting_pairing" || device.status === "paired")
    .map((device) => {
      const entry = ecosystem.entries.find((item: EcosystemReadinessEntry) => item.deviceId === device.id) ?? null
      return {
        id: device.id,
        name: device.name,
        platform: device.platform,
        platformDetail: device.platformDetail,
        status: device.status,
        stage: device.status === "awaiting_pairing" ? "awaiting_device_enrollment" : "paired_awaiting_owner_authorization",
        registeredAt: device.registeredAt,
        pairedAt: device.pairedAt,
        pairingExpiresAt: device.pairingExpiresAt,
        platformVerified: device.platformVerified,
        enrollmentMethod: entry?.enrollmentMethod ?? null,
        note: entry?.note ?? null,
      }
    })

  const shadowcoreStatus = await fetchShadowcoreStatus().catch(() => ({ state: "service_unavailable" as const }))
  const revocations = await summarizeShadowcoreRevocations()
  const lastSuccessfulAuthentication = authEvents.find((event) => event.action === "login" && event.outcome === "success") ?? null
  const lastFreshAuthorization = authEvents.find((event) => event.action === "owner_reauth" && event.outcome === "success") ?? null
  const lastProbe = probes[0] ?? null

  return json({
    checkedAt: new Date().toISOString(),
    owner: {
      ...recognition,
      proofChain: [...OWNER_PROOF_CHAIN],
      freshAuthorization: {
        active: false,
        ttlSeconds: OWNER_FRESH_AUTH_TTL_SECONDS,
        requiredFor: SENSITIVE_OWNER_OPERATIONS,
        purposes: Object.entries(OWNER_FRESH_AUTH_PURPOSES).map(([purpose, meta]) => ({
          purpose,
          label: meta.label,
          description: meta.description,
        })),
        note: "Fresh authorization means re-entering the owner password for one named sensitive operation. The resulting grant lasts 5 minutes and is bound to this session and operation only.",
      },
    },
    principals: describePrincipalClassifications(),
    ownerMapping: describeOwnerIdentityMapping(),
    lastSuccessfulAuthentication,
    lastFreshAuthorization,
    storeAvailable,
    devices,
    pendingApprovals,
    ecosystem: {
      entries: ecosystem.entries,
      summary: ecosystem.summary,
      targets: describeEcosystemTargets(),
    },
    restrictedCommands: describeRestrictedCommandPolicy(),
    shadowcore: {
      status: shadowcoreStatus,
      configuration: describeShadowcoreConfiguration(),
      revocations,
      lastProbe,
    },
    authorizationChain: {
      steps: DEVICE_CHAIN_ORDER.map((id) => ({ id, label: DEVICE_CHAIN_STEP_LABELS[id] })),
      capabilities: DEVICE_SHADOWCORE_CAPABILITY_IDS.map((id) => ({
        id,
        label: DEVICE_SHADOWCORE_CAPABILITIES[id].label,
        description: DEVICE_SHADOWCORE_CAPABILITIES[id].description,
        scope: DEVICE_SHADOWCORE_CAPABILITIES[id].scope,
      })),
    },
    audit: auditEvents,
    authEvents: authEvents.slice(0, 15),
  })
}
