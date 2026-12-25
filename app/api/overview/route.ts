import { NextRequest } from "next/server.js"
import { isSameOrigin, json, requireOwner } from "../../../lib/api-helpers.ts"
import { fetchShadowcoreStatus, describeShadowcoreConfiguration } from "../../../lib/shadowcore-client.ts"
import { getAdminSessionDetails, getAdminSessionToken, isAdminAuthConfigured } from "../../../lib/admin-session.ts"
import { isDatabaseConfigured } from "../../../lib/db.ts"
import { listAuditEvents, listConversations, listDevices, listShadowcoreProbes } from "../../../lib/workstation-store.ts"
import { deriveConnectionState } from "../../../lib/device-contract.ts"
import { deriveEcosystemReadiness } from "../../../lib/device-ecosystem.ts"
import { recognizeOwner } from "../../../lib/owner-identity.ts"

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

  const shadowcore = await fetchShadowcoreStatus().catch(() => ({ state: "service_unavailable" as const }))
  const databaseConfigured = isDatabaseConfigured()
  const shadowcoreConfiguration = describeShadowcoreConfiguration()

  let devices: { total: number; authorized: number; awaitingPairing: number; online: number } = { total: 0, authorized: 0, awaitingPairing: 0, online: 0 }
  let conversations = 0
  let audit: Array<{ id: number; createdAt: string; action: string; category: string; outcome: string }> = []
  let probes: Array<{ id: number; createdAt: string; state: string }> = []
  let ecosystemSummary = { targets: 5, registered: 0, authorized: 0, online: 0, pendingApproval: 0 }
  let ecosystemEntries: Array<{ targetId: string; label: string; state: string; connection: string; registered: boolean }> = []
  let storeAvailable = false

  if (databaseConfigured) {
    try {
      const [deviceList, conversationList, auditList, probeList] = await Promise.all([
        listDevices(auth.owner.email),
        listConversations(auth.owner.email),
        listAuditEvents({ limit: 6 }),
        listShadowcoreProbes(4),
      ])
      devices = {
        total: deviceList.length,
        authorized: deviceList.filter((device) => device.status === "authorized").length,
        awaitingPairing: deviceList.filter((device) => device.status === "awaiting_pairing").length,
        online: deviceList.filter((device) => deriveConnectionState(device) === "online").length,
      }
      const ecosystem = deriveEcosystemReadiness(deviceList)
      ecosystemSummary = ecosystem.summary
      ecosystemEntries = ecosystem.entries.map(({ targetId, label, state, connection, registered }) => ({ targetId, label, state, connection, registered }))
      conversations = conversationList.length
      audit = auditList.map(({ id, createdAt, action, category, outcome }) => ({ id, createdAt, action, category, outcome }))
      probes = probeList.map(({ id, createdAt, state }) => ({ id, createdAt, state }))
      storeAvailable = true
    } catch {
      storeAvailable = false
    }
  }

  return json({
    shadowcore: {
      state: shadowcore.state,
      ...(shadowcore.state === "verified" || shadowcore.state === "stale" ? { checkedAt: shadowcore.checkedAt } : {}),
      configuration: shadowcoreConfiguration,
    },
    ownerAuth: { configured: await isAdminAuthConfigured() },
    owner: {
      recognized: recognition.recognized,
      state: recognition.state,
      email: recognition.ownerEmail,
      role: recognition.role,
      administrator: recognition.administrator,
      primaryAdministrator: recognition.primaryAdministrator,
      sessionReference: recognition.session?.reference ?? null,
      sessionExpiresAt: recognition.session?.expiresAt ?? null,
      rememberedDevice: recognition.session?.rememberedDevice ?? false,
      detail: recognition.detail,
    },
    ecosystem: { summary: ecosystemSummary, entries: ecosystemEntries },
    database: { configured: databaseConfigured, operational: storeAvailable },
    engine: { configured: Boolean(process.env.FX1_LOCAL_API_TOKEN?.trim()) },
    deviceCredential: { configured: Boolean(process.env.FX1_DEVICE_ID?.trim() && process.env.FX1_DEVICE_TOKEN?.trim()) },
    devices,
    conversations,
    audit,
    probes,
    checkedAt: new Date().toISOString(),
  })
}
