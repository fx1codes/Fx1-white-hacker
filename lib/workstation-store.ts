import { createHash, randomUUID } from "node:crypto"
import { ensureWorkstationSchema, getDatabase, isDatabaseConfigured, type SqlClient } from "./db.ts"
import { consumeSignedHeartbeatTimestamp, parseSignedHeartbeatTimestamp } from "./heartbeat-replay.ts"
import {
  deviceSupportsRemoteActions,
  evaluatePermissionProfileGrant,
  evaluateRestrictedCommand,
} from "./device-agent-policy.ts"
import {
  DEVICE_ACTION_TTL_SECONDS,
  DEVICE_KEY_STORAGE,
  PAIRING_MAX_ATTEMPTS,
  PAIRING_TTL_SECONDS,
  deviceSessionExpiry,
  deviceTokenMatches,
  familyForDevice,
  generateDeviceToken,
  generatePairingCode,
  hashDeviceToken,
  hashPairingCode,
  isDeviceActionType,
  isDeviceKey,
  pairingCodeMatches,
  validateDeviceActionInput,
  validateDeviceActionResponse,
  validateDeviceHeartbeatProof,
  validateDeviceInput,
  validateDevicePublicKey,
  validateEnrollmentMetadata,
  validateHeartbeatInput,
  validateInspectionReport,
  validateVoiceTranscript,
  type DeviceActionStatus,
  type DeviceActionType,
  type DeviceCapabilities,
  type DeviceHeartbeatProof,
  type DeviceInput,
  type DeviceInspectionReport,
  type DeviceKeyStorage,
  type DevicePlatform,
  type DeviceStatus,
  type PermissionProfile,
} from "./device-contract.ts"

async function db(): Promise<SqlClient> {
  if (!isDatabaseConfigured()) throw new Error("The WHITE HACKER database is not configured on this deployment.")
  await ensureWorkstationSchema()
  return getDatabase()
}

function iso(value: unknown): string {
  if (value instanceof Date) return value.toISOString()
  if (typeof value === "string") return value
  if (typeof value === "number") return new Date(value).toISOString()
  return new Date(0).toISOString()
}

function isoOrNull(value: unknown): string | null {
  return value === null || value === undefined ? null : iso(value)
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value === "string") {
    try {
      const parsed: unknown = JSON.parse(value)
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Record<string, unknown> : {}
    } catch {
      return {}
    }
  }
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {}
}

/* ------------------------------------------------------------------ audit */

export type AuditEventInput = {
  actor: string
  category: string
  action: string
  target?: string | null
  outcome: string
  detail?: Record<string, unknown>
}

export type AuditEvent = {
  id: number
  createdAt: string
  actor: string
  category: string
  action: string
  target: string | null
  outcome: string
  detail: Record<string, unknown>
}

export async function recordAuditEvent(event: AuditEventInput): Promise<void> {
  const sql = await db()
  await sql.query(
    `INSERT INTO fx1_audit_events (actor, category, action, target, outcome, detail)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
    [event.actor.slice(0, 200), event.category.slice(0, 60), event.action.slice(0, 80), event.target?.slice(0, 200) ?? null, event.outcome.slice(0, 40), JSON.stringify(event.detail ?? {})],
  )
}

export async function listAuditEvents(options: { limit?: number; category?: string } = {}): Promise<AuditEvent[]> {
  const sql = await db()
  const limit = Math.min(Math.max(1, Math.trunc(options.limit ?? 100)), 300)
  const rows = options.category
    ? await sql.query(
        `SELECT id, created_at, actor, category, action, target, outcome, detail
         FROM fx1_audit_events WHERE category = $1 ORDER BY id DESC LIMIT $2`,
        [options.category, limit],
      )
    : await sql.query(
        `SELECT id, created_at, actor, category, action, target, outcome, detail
         FROM fx1_audit_events ORDER BY id DESC LIMIT $1`,
        [limit],
      )
  return (rows as Array<Record<string, unknown>>).map((row) => ({
    id: Number(row.id),
    createdAt: iso(row.created_at),
    actor: String(row.actor),
    category: String(row.category),
    action: String(row.action),
    target: row.target === null || row.target === undefined ? null : String(row.target),
    outcome: String(row.outcome),
    detail: asRecord(row.detail),
  }))
}

/* ---------------------------------------------------------------- devices */

export type DeviceRecord = {
  id: string
  ownerEmail: string
  name: string
  platform: DevicePlatform
  platformDetail: string
  osVersion: string
  deviceKey: string
  hasPublicKey: boolean
  status: DeviceStatus
  permissionProfile: PermissionProfile
  authorizationSource: string | null
  heartAuthorization: string
  registeredAt: string
  pairedAt: string | null
  authorizedAt: string | null
  lastSeenAt: string | null
  revokedAt: string | null
  notes: string | null
  pairing: { pending: boolean; expiresAt: string | null; attempts: number } | null
  hasCredential: boolean
  credentialIssuedAt: string | null
  credentialExpiresAt: string | null
  heartbeatCount: number
  companionVersion: string
  capabilities: DeviceCapabilities
  pushRegistered: boolean
  lastHeartbeat: Record<string, unknown> | null
  platformFamily: "android" | "ios" | "other"
  platformVerified: boolean
  platformVerifiedAt: string | null
  keyStorage: DeviceKeyStorage
  hasKeyAttestation: boolean
  inspection: DeviceInspectionReport | null
  inspectionReportedAt: string | null
}

function inspectionFromRow(value: unknown): DeviceInspectionReport | null {
  if (value === null || value === undefined) return null
  const parsed = validateInspectionReport(asRecord(value))
  return parsed.ok ? parsed.value : null
}

function keyStorageFromRow(value: unknown): DeviceKeyStorage {
  const raw = typeof value === "string" ? value : "unknown"
  return (DEVICE_KEY_STORAGE as readonly string[]).includes(raw) ? raw as DeviceKeyStorage : "unknown"
}

type DeviceRow = Record<string, unknown>

function mapDevice(row: DeviceRow): DeviceRecord {
  return {
    id: String(row.id),
    ownerEmail: String(row.owner_email),
    name: String(row.name),
    platform: String(row.platform) as DevicePlatform,
    platformDetail: String(row.platform_detail ?? ""),
    osVersion: String(row.os_version ?? ""),
    deviceKey: String(row.device_key),
    hasPublicKey: Boolean(row.public_key),
    status: String(row.status) as DeviceStatus,
    permissionProfile: String(row.permission_profile) as PermissionProfile,
    authorizationSource: row.authorization_source === null || row.authorization_source === undefined ? null : String(row.authorization_source),
    heartAuthorization: String(row.heart_authorization ?? "not_requested"),
    registeredAt: iso(row.registered_at),
    pairedAt: isoOrNull(row.paired_at),
    authorizedAt: isoOrNull(row.authorized_at),
    lastSeenAt: isoOrNull(row.last_seen_at),
    revokedAt: isoOrNull(row.revoked_at),
    notes: row.notes === null || row.notes === undefined ? null : String(row.notes),
    pairing: null,
    hasCredential: Boolean(row.device_token_hash),
    credentialIssuedAt: isoOrNull(row.device_token_issued_at),
    credentialExpiresAt: isoOrNull(row.device_token_expires_at),
    heartbeatCount: Number(row.heartbeat_count ?? 0),
    companionVersion: String(row.companion_version ?? ""),
    capabilities: asRecord(row.capabilities) as DeviceCapabilities,
    pushRegistered: Boolean(row.push_registered),
    lastHeartbeat: row.last_heartbeat === null || row.last_heartbeat === undefined ? null : asRecord(row.last_heartbeat),
    platformFamily: familyForDevice(String(row.platform), row.platform_detail === null || row.platform_detail === undefined ? null : String(row.platform_detail)),
    platformVerified: Boolean(row.platform_verified_at),
    platformVerifiedAt: isoOrNull(row.platform_verified_at),
    keyStorage: keyStorageFromRow(row.key_storage),
    hasKeyAttestation: Boolean(row.key_attestation),
    inspection: inspectionFromRow(row.inspection),
    inspectionReportedAt: isoOrNull(row.inspection_reported_at),
  }
}

export async function listDevices(ownerEmail: string): Promise<DeviceRecord[]> {
  const sql = await db()
  const devices = await sql.query(
    `SELECT * FROM fx1_devices WHERE owner_email = $1 ORDER BY registered_at DESC LIMIT 200`,
    [ownerEmail],
  ) as DeviceRow[]
  const challenges = await sql.query(
    `SELECT device_id, expires_at, attempts
     FROM fx1_device_pairing_challenges
     WHERE owner_email = $1 AND consumed_at IS NULL
     ORDER BY created_at DESC`,
    [ownerEmail],
  ) as DeviceRow[]
  const pending = new Map<string, { expiresAt: string; attempts: number }>()
  for (const challenge of challenges) {
    const deviceId = String(challenge.device_id)
    if (!pending.has(deviceId)) pending.set(deviceId, { expiresAt: iso(challenge.expires_at), attempts: Number(challenge.attempts) })
  }
  return devices.map((row) => {
    const device = mapDevice(row)
    const challenge = pending.get(device.id)
    if (challenge && Date.parse(challenge.expiresAt) > Date.now()) {
      device.pairing = { pending: true, expiresAt: challenge.expiresAt, attempts: challenge.attempts }
    }
    return device
  })
}

export async function createDevice(
  ownerEmail: string,
  input: unknown,
): Promise<{ ok: true; device: DeviceRecord; pairingCode: string; challengeExpiresAt: string } | { ok: false; error: string }> {
  const validated = validateDeviceInput(input)
  if (!validated.ok) return { ok: false, error: validated.error }
  const details: DeviceInput = validated.value
  const sql = await db()
  const id = randomUUID()
  const deviceKey = randomUUID()
  const rows = await sql.query(
    `INSERT INTO fx1_devices (id, owner_email, name, platform, platform_detail, os_version, device_key, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, 'awaiting_pairing')
     RETURNING *`,
    [id, ownerEmail, details.name, details.platform, details.platformDetail, details.osVersion, deviceKey],
  ) as DeviceRow[]
  const pairingCode = generatePairingCode()
  const expiresAt = new Date(Date.now() + PAIRING_TTL_SECONDS * 1000)
  await sql.query(
    `INSERT INTO fx1_device_pairing_challenges (id, device_id, owner_email, code_hash, expires_at)
     VALUES ($1, $2, $3, $4, $5)`,
    [randomUUID(), id, ownerEmail, hashPairingCode(pairingCode), expiresAt.toISOString()],
  )
  return {
    ok: true,
    device: mapDevice(rows[0]),
    pairingCode,
    challengeExpiresAt: expiresAt.toISOString(),
  }
}

export async function regeneratePairingChallenge(
  ownerEmail: string,
  deviceId: string,
): Promise<{ ok: true; pairingCode: string; challengeExpiresAt: string } | { ok: false; error: string; status?: number }> {
  const sql = await db()
  const devices = await sql.query(
    `SELECT id, status FROM fx1_devices WHERE id = $1 AND owner_email = $2`,
    [deviceId, ownerEmail],
  ) as DeviceRow[]
  if (devices.length === 0) return { ok: false, error: "Device not found.", status: 404 }
  if (String(devices[0].status) !== "awaiting_pairing") {
    return { ok: false, error: "A new pairing code is only available while the device is awaiting pairing.", status: 409 }
  }
  await sql.query(
    `UPDATE fx1_device_pairing_challenges SET consumed_at = now()
     WHERE device_id = $1 AND owner_email = $2 AND consumed_at IS NULL`,
    [deviceId, ownerEmail],
  )
  const pairingCode = generatePairingCode()
  const expiresAt = new Date(Date.now() + PAIRING_TTL_SECONDS * 1000)
  await sql.query(
    `INSERT INTO fx1_device_pairing_challenges (id, device_id, owner_email, code_hash, expires_at)
     VALUES ($1, $2, $3, $4, $5)`,
    [randomUUID(), deviceId, ownerEmail, hashPairingCode(pairingCode), expiresAt.toISOString()],
  )
  return { ok: true, pairingCode, challengeExpiresAt: expiresAt.toISOString() }
}

export async function renameDevice(
  ownerEmail: string,
  deviceId: string,
  name: unknown,
): Promise<{ ok: true; device: DeviceRecord } | { ok: false; error: string; status?: number }> {
  const trimmed = typeof name === "string" ? name.trim() : ""
  if (trimmed.length < 1 || trimmed.length > 80) return { ok: false, error: "Device name must be 1–80 characters.", status: 400 }
  const sql = await db()
  const rows = await sql.query(
    `UPDATE fx1_devices SET name = $1, updated_at = now()
     WHERE id = $2 AND owner_email = $3 AND status <> 'revoked'
     RETURNING *`,
    [trimmed, deviceId, ownerEmail],
  ) as DeviceRow[]
  if (rows.length === 0) return { ok: false, error: "Device not found or already revoked.", status: 404 }
  return { ok: true, device: mapDevice(rows[0]) }
}

export async function authorizeDevice(
  ownerEmail: string,
  deviceId: string,
  permissionProfile: unknown,
): Promise<{ ok: true; device: DeviceRecord } | { ok: false; error: string; status?: number }> {
  if (permissionProfile !== "monitor" && permissionProfile !== "standard") {
    return { ok: false, error: "Choose a supported permission profile (monitor or standard).", status: 400 }
  }
  const sql = await db()
  const existing = await sql.query(
    `SELECT id, status, platform, platform_detail FROM fx1_devices WHERE id = $1 AND owner_email = $2`,
    [deviceId, ownerEmail],
  ) as DeviceRow[]
  if (existing.length === 0) return { ok: false, error: "Device not found.", status: 404 }
  if (String(existing[0].status) !== "paired") {
    return { ok: false, error: "Only a paired device can be authorized. Complete pairing first.", status: 409 }
  }
  // Smart TVs and other companion-less records cannot receive remote actions,
  // so the standard profile is refused server-side before anything is granted.
  const grant = evaluatePermissionProfileGrant(
    {
      platform: String(existing[0].platform),
      platformDetail: existing[0].platform_detail === null || existing[0].platform_detail === undefined ? null : String(existing[0].platform_detail),
    },
    permissionProfile,
  )
  if (!grant.allowed) return { ok: false, error: grant.reason, status: 400 }
  const rows = await sql.query(
    `UPDATE fx1_devices
     SET status = 'authorized', permission_profile = $1, authorized_at = now(), updated_at = now(),
         authorization_source = 'owner_local', heart_authorization = 'not_available'
     WHERE id = $2 AND owner_email = $3 AND status = 'paired'
     RETURNING *`,
    [permissionProfile, deviceId, ownerEmail],
  ) as DeviceRow[]
  if (rows.length === 0) {
    return { ok: false, error: "Only a paired device can be authorized. Complete pairing first.", status: 409 }
  }
  return { ok: true, device: mapDevice(rows[0]) }
}

export async function getDeviceForOwner(ownerEmail: string, deviceId: string): Promise<DeviceRecord | null> {
  const sql = await db()
  const rows = await sql.query(
    `SELECT * FROM fx1_devices WHERE id = $1 AND owner_email = $2`,
    [deviceId, ownerEmail],
  ) as DeviceRow[]
  return rows.length > 0 ? mapDevice(rows[0]) : null
}

export async function revokeDevice(
  ownerEmail: string,
  deviceId: string,
): Promise<{ ok: true; device: DeviceRecord } | { ok: false; error: string; status?: number }> {
  const sql = await db()
  const rows = await sql.query(
    `UPDATE fx1_devices
     SET status = 'revoked', revoked_at = now(), permission_profile = 'none', updated_at = now(),
         device_token_hash = NULL, device_token_issued_at = NULL, device_token_expires_at = NULL,
         push_registered = FALSE, push_token = NULL
     WHERE id = $1 AND owner_email = $2 AND status <> 'revoked'
     RETURNING *`,
    [deviceId, ownerEmail],
  ) as DeviceRow[]
  if (rows.length === 0) return { ok: false, error: "Device not found or already revoked.", status: 404 }
  await sql.query(
    `UPDATE fx1_device_pairing_challenges SET consumed_at = now()
     WHERE device_id = $1 AND owner_email = $2 AND consumed_at IS NULL`,
    [deviceId, ownerEmail],
  )
  await sql.query(
    `UPDATE fx1_device_actions SET status = 'cancelled', responded_at = now()
     WHERE device_id = $1 AND owner_email = $2 AND status = 'pending'`,
    [deviceId, ownerEmail],
  )
  await sql.query(
    `DELETE FROM fx1_device_heartbeat_replay WHERE device_id = $1 AND owner_email = $2`,
    [deviceId, ownerEmail],
  )
  return { ok: true, device: mapDevice(rows[0]) }
}

export type EnrollmentResult =
  | {
      ok: true
      deviceId: string
      status: "paired"
      pairedAt: string
      deviceToken: string
      tokenExpiresAt: string
      platformFamily: "android" | "ios" | "other"
      platformVerified: boolean
      keyStorage: DeviceKeyStorage
      inspectionReported: boolean
    }
  | { ok: false; reason: "invalid_request" | "invalid_or_expired_code" | "rate_limited" | "already_paired" | "platform_mismatch" }

/**
 * Device-side enrollment. The device proves possession of the short-lived pairing
 * code that the owner generated for its device key. Enrollment only reaches the
 * `paired` state; authorization stays an explicit owner action. The device also
 * reports what it actually detected at runtime (inspection), which is accepted
 * only when its OS family matches the owner's registration for that device key.
 */
export async function enrollDevice(input: unknown): Promise<EnrollmentResult> {
  const record = input && typeof input === "object" && !Array.isArray(input) ? input as Record<string, unknown> : null
  if (!record || !isDeviceKey(record.deviceKey) || typeof record.pairingCode !== "string") {
    return { ok: false, reason: "invalid_request" }
  }
  const publicKey = validateDevicePublicKey(record.publicKey)
  if (!publicKey.ok) return { ok: false, reason: "invalid_request" }
  const metadata = validateEnrollmentMetadata(record)
  if (!metadata.ok) return { ok: false, reason: "invalid_request" }
  const osVersion = typeof record.osVersion === "string" ? record.osVersion.trim().slice(0, 60) : ""
  const inspection = metadata.value.inspection
  const reportedOsVersion = inspection?.osVersion ? inspection.osVersion.slice(0, 60) : osVersion

  const sql = await db()
  const devices = await sql.query(
    `SELECT id, owner_email, status, platform, platform_detail FROM fx1_devices WHERE device_key = $1`,
    [record.deviceKey],
  ) as DeviceRow[]
  if (devices.length === 0) return { ok: false, reason: "invalid_or_expired_code" }
  const device = devices[0]
  if (String(device.status) === "revoked") return { ok: false, reason: "invalid_or_expired_code" }
  if (String(device.status) !== "awaiting_pairing") return { ok: false, reason: "already_paired" }

  const platformFamily = familyForDevice(String(device.platform), device.platform_detail === null || device.platform_detail === undefined ? null : String(device.platform_detail))
  if (inspection && inspection.platform !== platformFamily) {
    return { ok: false, reason: "platform_mismatch" }
  }
  const platformVerified = Boolean(inspection) && platformFamily !== "other" && inspection?.platform === platformFamily

  const challenges = await sql.query(
    `SELECT id, code_hash, expires_at, attempts
     FROM fx1_device_pairing_challenges
     WHERE device_id = $1 AND consumed_at IS NULL
     ORDER BY created_at DESC LIMIT 1`,
    [String(device.id)],
  ) as DeviceRow[]
  if (challenges.length === 0) return { ok: false, reason: "invalid_or_expired_code" }
  const challenge = challenges[0]
  const challengeId = String(challenge.id)

  if (Number(challenge.attempts) >= PAIRING_MAX_ATTEMPTS) {
    await sql.query(`UPDATE fx1_device_pairing_challenges SET consumed_at = now() WHERE id = $1`, [challengeId])
    return { ok: false, reason: "rate_limited" }
  }
  // Count the attempt before checking the code so brute force is bounded even on failure.
  await sql.query(`UPDATE fx1_device_pairing_challenges SET attempts = attempts + 1 WHERE id = $1`, [challengeId])

  if (Date.parse(iso(challenge.expires_at)) <= Date.now()) {
    return { ok: false, reason: "invalid_or_expired_code" }
  }
  if (!pairingCodeMatches(record.pairingCode, String(challenge.code_hash))) {
    return { ok: false, reason: "invalid_or_expired_code" }
  }

  const deviceToken = generateDeviceToken()
  const now = Date.now()
  const tokenExpiresAt = deviceSessionExpiry(now, now)
  const credentialId = metadata.value.platformCredentialId
  const attestation = credentialId
    ? {
        type: "platform_authenticator",
        credentialIdHash: createHash("sha256").update(credentialId, "utf8").digest("hex"),
        transports: ["internal"],
        registeredAt: new Date(now).toISOString(),
      }
    : null
  const updated = await sql.query(
    `UPDATE fx1_devices
     SET status = 'paired', paired_at = now(), last_seen_at = now(), updated_at = now(),
         public_key = COALESCE($1, public_key),
         os_version = CASE WHEN $2 <> '' THEN $2 ELSE os_version END,
         device_token_hash = $3, device_token_issued_at = now(), device_token_expires_at = $4,
         inspection = COALESCE($5::jsonb, inspection),
         inspection_reported_at = CASE WHEN $5::jsonb IS NOT NULL THEN now() ELSE inspection_reported_at END,
         key_storage = CASE WHEN $6 <> 'unknown' THEN $6 ELSE key_storage END,
         key_attestation = COALESCE($7::jsonb, key_attestation),
         platform_verified_at = CASE WHEN $8::boolean THEN now() ELSE platform_verified_at END
     WHERE id = $9 AND status = 'awaiting_pairing'
     RETURNING id, paired_at, key_storage`,
    [
      publicKey.value,
      reportedOsVersion,
      hashDeviceToken(deviceToken),
      tokenExpiresAt,
      inspection ? JSON.stringify(inspection) : null,
      metadata.value.keyStorage,
      attestation ? JSON.stringify(attestation) : null,
      platformVerified,
      String(device.id),
    ],
  ) as DeviceRow[]
  await sql.query(`UPDATE fx1_device_pairing_challenges SET consumed_at = now() WHERE id = $1`, [challengeId])
  if (updated.length === 0) return { ok: false, reason: "already_paired" }
  // A fresh enrollment credential/key starts a new signed-heartbeat epoch for this device.
  await sql.query(
    `DELETE FROM fx1_device_heartbeat_replay WHERE device_id = $1 AND owner_email = $2`,
    [String(device.id), String(device.owner_email)],
  )
  if (inspection) {
    await sql.query(
      `INSERT INTO fx1_device_inspections (device_id, owner_email, key_storage, source, inspection)
       VALUES ($1, $2, $3, 'enrollment', $4::jsonb)`,
      [String(device.id), String(device.owner_email), metadata.value.keyStorage, JSON.stringify(inspection)],
    ).catch(() => undefined)
  }
  return {
    ok: true,
    deviceId: String(updated[0].id),
    status: "paired",
    pairedAt: iso(updated[0].paired_at),
    deviceToken,
    tokenExpiresAt,
    platformFamily,
    platformVerified,
    keyStorage: keyStorageFromRow(updated[0].key_storage),
    inspectionReported: inspection !== null,
  }
}

/* ------------------------------------------- enrolled device authentication */

export type DeviceAuthResult =
  | { ok: true; device: DeviceRecord; row: DeviceRow }
  | { ok: false; reason: "invalid_or_expired_credential" }

/**
 * Device-side authentication. The device presents its device key (public id)
 * plus the bearer credential issued once at enrollment. Only the SHA-256 hash
 * is stored, so a database read never yields a usable credential.
 */
async function authenticateDeviceRecord(deviceKey: unknown, token: unknown): Promise<DeviceAuthResult> {
  if (!isDeviceKey(deviceKey) || typeof token !== "string") return { ok: false, reason: "invalid_or_expired_credential" }
  const sql = await db()
  const rows = await sql.query(`SELECT * FROM fx1_devices WHERE device_key = $1`, [deviceKey]) as DeviceRow[]
  if (rows.length === 0) return { ok: false, reason: "invalid_or_expired_credential" }
  const row = rows[0]
  if (String(row.status) === "revoked") return { ok: false, reason: "invalid_or_expired_credential" }
  if (!deviceTokenMatches(token, row.device_token_hash)) return { ok: false, reason: "invalid_or_expired_credential" }
  const expiresAt = row.device_token_expires_at ? Date.parse(iso(row.device_token_expires_at)) : 0
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return { ok: false, reason: "invalid_or_expired_credential" }
  return { ok: true, device: mapDevice(row), row }
}

export function extractDeviceCredential(request: Request): { deviceKey: string | null; token: string | null } {
  const authorization = request.headers.get("authorization") ?? ""
  const match = /^Bearer\s+(\S+)$/i.exec(authorization)
  return { deviceKey: request.headers.get("x-device-key"), token: match ? match[1] : null }
}

export type DeviceActionRecord = {
  id: string
  deviceId: string
  actionType: DeviceActionType
  message: string | null
  probe: string | null
  status: DeviceActionStatus
  createdAt: string
  expiresAt: string
  deliveredAt: string | null
  respondedAt: string | null
  result: Record<string, unknown> | null
}

function mapAction(row: DeviceRow, now = Date.now()): DeviceActionRecord {
  const rawStatus = String(row.status) as DeviceActionStatus
  const expiresAt = iso(row.expires_at)
  const status: DeviceActionStatus = rawStatus === "pending" && Date.parse(expiresAt) <= now ? "expired" : rawStatus
  return {
    id: String(row.id),
    deviceId: String(row.device_id),
    actionType: String(row.action_type) as DeviceActionType,
    message: row.message === null || row.message === undefined ? null : String(row.message),
    probe: row.probe === null || row.probe === undefined ? null : String(row.probe),
    status,
    createdAt: iso(row.created_at),
    expiresAt,
    deliveredAt: isoOrNull(row.delivered_at),
    respondedAt: isoOrNull(row.responded_at),
    result: row.result === null || row.result === undefined ? null : asRecord(row.result),
  }
}

export type HeartbeatResult =
  | {
      ok: true
      device: DeviceRecord
      authorized: boolean
      pendingActions: DeviceActionRecord[]
      tokenExpiresAt: string
      platformVerified: boolean
      keyStorage: DeviceKeyStorage
    }
  | { ok: false; reason: "invalid_or_expired_credential" | "invalid_signature" | "invalid_request" | "replayed_heartbeat" | "not_enrolled" }

export async function recordDeviceHeartbeat(
  deviceKey: unknown,
  token: unknown,
  input: unknown,
  proof?: DeviceHeartbeatProof,
): Promise<HeartbeatResult> {
  const validated = validateHeartbeatInput(input)
  if (!validated.ok) return { ok: false, reason: "invalid_request" }
  const auth = await authenticateDeviceRecord(deviceKey, token)
  if (!auth.ok) return { ok: false, reason: "invalid_or_expired_credential" }
  if (auth.device.status !== "paired" && auth.device.status !== "authorized") return { ok: false, reason: "not_enrolled" }

  const storedPublicKey = typeof auth.row.public_key === "string" && auth.row.public_key.length > 0 ? auth.row.public_key : null
  let signedTimestampMs: number | null = null
  if (storedPublicKey) {
    const deviceProof = proof ?? { signature: null, timestamp: null, bodySha256: null }
    const verified = validateDeviceHeartbeatProof(storedPublicKey, auth.device.deviceKey, deviceProof)
    if (!verified) return { ok: false, reason: "invalid_signature" }
    signedTimestampMs = parseSignedHeartbeatTimestamp(deviceProof.timestamp)
    if (signedTimestampMs === null) return { ok: false, reason: "invalid_signature" }
  }

  const heartbeat = validated.value
  const inspection = heartbeat.inspection
  if (inspection && inspection.platform !== auth.device.platformFamily) {
    return { ok: false, reason: "invalid_request" }
  }
  const platformVerifiedNow = Boolean(inspection) && auth.device.platformFamily !== "other"
  const previousInspection = inspectionFromRow(auth.row.inspection)
  const inspectionChanged = inspection !== null && JSON.stringify(previousInspection) !== JSON.stringify(inspection)

  const sql = await db()
  if (signedTimestampMs !== null) {
    // Reject a captured heartbeat replayed, or delivered out of order, for this device.
    const accepted = await consumeSignedHeartbeatTimestamp(sql, {
      deviceId: auth.device.id,
      ownerEmail: auth.device.ownerEmail,
      timestampMs: signedTimestampMs,
    })
    if (!accepted) return { ok: false, reason: "replayed_heartbeat" }
  }
  const now = Date.now()
  const issuedAtMs = auth.row.device_token_issued_at ? Date.parse(iso(auth.row.device_token_issued_at)) : now
  const tokenExpiresAt = deviceSessionExpiry(Number.isFinite(issuedAtMs) ? issuedAtMs : now, now)
  const reported = {
    reportedAt: new Date(now).toISOString(),
    appVersion: heartbeat.appVersion,
    osVersion: inspection?.osVersion || heartbeat.osVersion,
    network: heartbeat.network,
    capabilities: heartbeat.capabilities,
    pushRegistered: heartbeat.pushToken !== null,
    inspection: inspection
      ? {
          platform: inspection.platform,
          model: inspection.model,
          manufacturer: inspection.manufacturer,
          browser: inspection.browser,
          storage: inspection.storage,
          network: inspection.network,
          permissions: inspection.permissions,
          platformAuthenticatorAvailable: inspection.platformAuthenticatorAvailable,
        }
      : null,
  }
  const updated = await sql.query(
    `UPDATE fx1_devices
     SET last_seen_at = now(), heartbeat_count = heartbeat_count + 1, updated_at = now(),
         companion_version = $1,
         capabilities = $2::jsonb,
         last_heartbeat = $3::jsonb,
         os_version = CASE WHEN $4 <> '' THEN $4 ELSE os_version END,
         push_token = COALESCE($5, push_token),
         push_registered = CASE WHEN $5 IS NOT NULL THEN TRUE ELSE push_registered END,
         device_token_expires_at = $6,
         inspection = CASE WHEN $7::jsonb IS NOT NULL THEN $7::jsonb ELSE inspection END,
         inspection_reported_at = CASE WHEN $7::jsonb IS NOT NULL THEN now() ELSE inspection_reported_at END,
         platform_verified_at = CASE WHEN $8::boolean THEN COALESCE(platform_verified_at, now()) ELSE platform_verified_at END
     WHERE id = $9 AND status IN ('paired', 'authorized')
     RETURNING *`,
    [
      heartbeat.appVersion,
      JSON.stringify(heartbeat.capabilities),
      JSON.stringify(reported),
      inspection?.osVersion || heartbeat.osVersion,
      heartbeat.pushToken,
      tokenExpiresAt,
      inspection ? JSON.stringify(inspection) : null,
      platformVerifiedNow,
      auth.device.id,
    ],
  ) as DeviceRow[]
  if (updated.length === 0) return { ok: false, reason: "not_enrolled" }
  const device = mapDevice(updated[0])
  const authorized = device.status === "authorized"

  if (inspectionChanged && inspection) {
    await sql.query(
      `INSERT INTO fx1_device_inspections (device_id, owner_email, key_storage, source, inspection)
       VALUES ($1, $2, $3, 'heartbeat', $4::jsonb)`,
      [device.id, device.ownerEmail, device.keyStorage, JSON.stringify(inspection)],
    ).catch(() => undefined)
    await recordAuditEvent({
      actor: `device:${device.id}`,
      category: "device",
      action: "device_inspection_reported",
      target: device.id,
      outcome: "recorded",
      detail: {
        platform: inspection.platform,
        model: inspection.model,
        manufacturer: inspection.manufacturer,
        osVersion: inspection.osVersion,
        browser: inspection.browser,
        keyStorage: device.keyStorage,
        platformAuthenticatorAvailable: inspection.platformAuthenticatorAvailable,
        storage: inspection.storage,
      },
    }).catch(() => undefined)
  }

  const pendingActions: DeviceActionRecord[] = []
  if (authorized && device.permissionProfile === "standard") {
    const rows = await sql.query(
      `SELECT * FROM fx1_device_actions
       WHERE device_id = $1 AND status = 'pending' AND expires_at > now()
       ORDER BY created_at ASC LIMIT 3`,
      [device.id],
    ) as DeviceRow[]
    for (const row of rows) {
      pendingActions.push(mapAction(row, now))
      if (!row.delivered_at) {
        await sql.query(`UPDATE fx1_device_actions SET delivered_at = now() WHERE id = $1 AND delivered_at IS NULL`, [String(row.id)])
      }
    }
  }
  return {
    ok: true,
    device,
    authorized,
    pendingActions,
    tokenExpiresAt,
    platformVerified: device.platformVerified,
    keyStorage: device.keyStorage,
  }
}

export async function revokeDeviceSession(
  deviceKey: unknown,
  token: unknown,
): Promise<{ ok: true; deviceId: string } | { ok: false; reason: "invalid_or_expired_credential" }> {
  const auth = await authenticateDeviceRecord(deviceKey, token)
  if (!auth.ok) return { ok: false, reason: "invalid_or_expired_credential" }
  const sql = await db()
  await sql.query(
    `UPDATE fx1_devices
     SET status = 'awaiting_pairing', paired_at = NULL, authorized_at = NULL, last_seen_at = NULL,
         permission_profile = 'none', authorization_source = NULL, heart_authorization = 'not_requested',
         device_token_hash = NULL, device_token_issued_at = NULL, device_token_expires_at = NULL,
         push_registered = FALSE, push_token = NULL, updated_at = now()
     WHERE id = $1`,
    [auth.device.id],
  )
  await sql.query(
    `UPDATE fx1_device_actions SET status = 'cancelled', responded_at = now()
     WHERE device_id = $1 AND status = 'pending'`,
    [auth.device.id],
  )
  return { ok: true, deviceId: auth.device.id }
}

export async function recordDeviceVoiceTranscript(
  deviceKey: unknown,
  token: unknown,
  input: unknown,
): Promise<{ ok: true } | { ok: false; reason: "invalid_or_expired_credential" | "invalid_request" | "not_authorized" }> {
  const validated = validateVoiceTranscript(input)
  if (!validated.ok) return { ok: false, reason: "invalid_request" }
  const auth = await authenticateDeviceRecord(deviceKey, token)
  if (!auth.ok) return { ok: false, reason: "invalid_or_expired_credential" }
  if (auth.device.status !== "authorized" || auth.device.permissionProfile !== "standard") {
    return { ok: false, reason: "not_authorized" }
  }
  await recordAuditEvent({
    actor: `device:${auth.device.id}`,
    category: "device",
    action: "device_voice_transcript",
    target: auth.device.id,
    outcome: "received",
    detail: { transcript: validated.value, length: validated.value.length },
  })
  return { ok: true }
}

/* ------------------------------------------------------ owner-approved actions */

export async function createDeviceAction(
  ownerEmail: string,
  deviceId: string,
  input: unknown,
): Promise<{ ok: true; action: DeviceActionRecord } | { ok: false; error: string; status?: number }> {
  const validated = validateDeviceActionInput(input)
  if (!validated.ok) return { ok: false, error: validated.error, status: 400 }
  const sql = await db()
  const devices = await sql.query(
    `SELECT id, status, platform, platform_detail, permission_profile FROM fx1_devices WHERE id = $1 AND owner_email = $2`,
    [deviceId, ownerEmail],
  ) as DeviceRow[]
  if (devices.length === 0) return { ok: false, error: "Device not found.", status: 404 }
  const device = devices[0]
  if (String(device.status) !== "authorized") {
    return { ok: false, error: "Only an owner-authorized device can receive approved actions.", status: 409 }
  }
  if (String(device.permission_profile) !== "standard") {
    return { ok: false, error: "The standard permission profile is required for remote actions.", status: 403 }
  }
  const platform = String(device.platform)
  const platformDetail = device.platform_detail === null || device.platform_detail === undefined ? null : String(device.platform_detail)
  if (!deviceSupportsRemoteActions(platform, platformDetail)) {
    return { ok: false, error: "This device type has no companion or agent and cannot receive remote actions.", status: 403 }
  }
  let probe: string | null = null
  if (validated.value.type === "diagnostic_probe") {
    const evaluation = evaluateRestrictedCommand(
      { platform, platformDetail, status: String(device.status), permissionProfile: String(device.permission_profile) },
      validated.value.probe,
    )
    if (!evaluation.allowed) {
      const status = evaluation.code === "probe_not_allowlisted" ? 400 : evaluation.code === "device_not_authorized" ? 409 : 403
      return { ok: false, error: evaluation.reason, status }
    }
    probe = evaluation.probe
  }
  await sql.query(
    `UPDATE fx1_device_actions SET status = 'expired'
     WHERE device_id = $1 AND status = 'pending' AND expires_at <= now()`,
    [deviceId],
  )
  const expiresAt = new Date(Date.now() + DEVICE_ACTION_TTL_SECONDS * 1000).toISOString()
  const rows = await sql.query(
    `INSERT INTO fx1_device_actions (id, device_id, owner_email, action_type, message, probe, status, expires_at, created_by)
     VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8)
     RETURNING *`,
    [randomUUID(), deviceId, ownerEmail, validated.value.type, validated.value.message, probe, expiresAt, ownerEmail],
  ) as DeviceRow[]
  return { ok: true, action: mapAction(rows[0]) }
}

export async function listDeviceActions(ownerEmail: string, deviceId: string, limit = 10): Promise<DeviceActionRecord[]> {
  const sql = await db()
  const bounded = Math.min(Math.max(1, Math.trunc(limit)), 50)
  const rows = await sql.query(
    `SELECT a.* FROM fx1_device_actions a
     JOIN fx1_devices d ON d.id = a.device_id
     WHERE a.device_id = $1 AND d.owner_email = $2
     ORDER BY a.created_at DESC LIMIT $3`,
    [deviceId, ownerEmail, bounded],
  ) as DeviceRow[]
  return rows.map((row) => mapAction(row))
}

export async function respondToDeviceAction(
  deviceKey: unknown,
  token: unknown,
  input: unknown,
): Promise<{ ok: true; action: DeviceActionRecord } | { ok: false; error: string; status?: number }> {
  const raw = input && typeof input === "object" && !Array.isArray(input) ? input as Record<string, unknown> : null
  const validated = validateDeviceActionResponse(raw, raw?.result)
  if (!validated.ok) return { ok: false, error: validated.error, status: 400 }
  const auth = await authenticateDeviceRecord(deviceKey, token)
  if (!auth.ok) return { ok: false, error: "Device credential is invalid or session expired.", status: 401 }
  if (auth.device.status !== "authorized" || auth.device.permissionProfile !== "standard") {
    return { ok: false, error: "Device is not authorized for remote actions.", status: 403 }
  }
  const sql = await db()
  const rows = await sql.query(
    `SELECT * FROM fx1_device_actions WHERE id = $1 AND device_id = $2`,
    [validated.value.actionId, auth.device.id],
  ) as DeviceRow[]
  if (rows.length === 0) return { ok: false, error: "Action not found.", status: 404 }
  const action = mapAction(rows[0])
  if (action.status === "expired") return { ok: false, error: "Action expired before it was confirmed on the device.", status: 409 }
  if (action.status !== "pending") return { ok: false, error: "Action has already been answered.", status: 409 }
  if (!isDeviceActionType(action.actionType)) return { ok: false, error: "Unsupported device action.", status: 400 }

  if (validated.value.decision === "decline") {
    const updated = await sql.query(
      `UPDATE fx1_device_actions SET status = 'declined', responded_at = now()
       WHERE id = $1 AND status = 'pending' RETURNING *`,
      [action.id],
    ) as DeviceRow[]
    if (updated.length === 0) return { ok: false, error: "Action has already been answered.", status: 409 }
    return { ok: true, action: mapAction(updated[0]) }
  }

  if (action.actionType !== "notify" && validated.value.result === null) {
    return { ok: false, error: "An accepted action must include its result.", status: 400 }
  }
  const storedResult = action.actionType === "notify" ? {} : validated.value.result
  const updated = await sql.query(
    `UPDATE fx1_device_actions SET status = 'executed', responded_at = now(), result = $2::jsonb
     WHERE id = $1 AND status = 'pending' RETURNING *`,
    [action.id, JSON.stringify(storedResult)],
  ) as DeviceRow[]
  if (updated.length === 0) return { ok: false, error: "Action has already been answered.", status: 409 }
  return { ok: true, action: mapAction(updated[0]) }
}

export type DeviceInspectionEntry = {
  id: number
  reportedAt: string
  source: string
  keyStorage: DeviceKeyStorage
  inspection: DeviceInspectionReport
}

export type DeviceDiagnostics = {
  device: DeviceRecord
  connection: "online" | "offline"
  session: { active: boolean; issuedAt: string | null; expiresAt: string | null; remainingSeconds: number }
  actions: DeviceActionRecord[]
  inspections: DeviceInspectionEntry[]
  audit: AuditEvent[]
}

export async function getDeviceDiagnostics(ownerEmail: string, deviceId: string): Promise<DeviceDiagnostics | null> {
  const sql = await db()
  const rows = await sql.query(
    `SELECT * FROM fx1_devices WHERE id = $1 AND owner_email = $2`,
    [deviceId, ownerEmail],
  ) as DeviceRow[]
  if (rows.length === 0) return null
  const device = mapDevice(rows[0])
  const auditRows = await sql.query(
    `SELECT id, created_at, actor, category, action, target, outcome, detail
     FROM fx1_audit_events WHERE target = $1 AND category = 'device'
     ORDER BY id DESC LIMIT 25`,
    [deviceId],
  ) as DeviceRow[]
  const actions = await listDeviceActions(ownerEmail, deviceId, 10)
  const inspectionRows = await sql.query(
    `SELECT id, reported_at, source, key_storage, inspection
     FROM fx1_device_inspections WHERE device_id = $1 AND owner_email = $2
     ORDER BY id DESC LIMIT 10`,
    [deviceId, ownerEmail],
  ) as DeviceRow[]
  const inspections: DeviceInspectionEntry[] = []
  for (const row of inspectionRows) {
    const inspection = inspectionFromRow(row.inspection)
    if (!inspection) continue
    inspections.push({
      id: Number(row.id),
      reportedAt: iso(row.reported_at),
      source: String(row.source),
      keyStorage: keyStorageFromRow(row.key_storage),
      inspection,
    })
  }
  const expiresMs = device.credentialExpiresAt ? Date.parse(device.credentialExpiresAt) : NaN
  const remainingSeconds = Number.isFinite(expiresMs) ? Math.max(0, Math.round((expiresMs - Date.now()) / 1000)) : 0
  return {
    device,
    connection: device.status === "revoked" || !device.lastSeenAt
      ? "offline"
      : Date.now() - Date.parse(device.lastSeenAt) <= 5 * 60 * 1000 ? "online" : "offline",
    session: {
      active: device.hasCredential && remainingSeconds > 0,
      issuedAt: device.credentialIssuedAt,
      expiresAt: device.credentialExpiresAt,
      remainingSeconds,
    },
    actions,
    inspections,
    audit: auditRows.map((row) => ({
      id: Number(row.id),
      createdAt: iso(row.created_at),
      actor: String(row.actor),
      category: String(row.category),
      action: String(row.action),
      target: row.target === null || row.target === undefined ? null : String(row.target),
      outcome: String(row.outcome),
      detail: asRecord(row.detail),
    })),
  }
}

/* ---------------------------------------------------------- conversations */

export type MessageRecord = {
  id: string
  role: "user" | "assistant"
  content: string
  backend: string | null
  provider: string | null
  model: string | null
  requestId: string | null
  createdAt: string
}

export type ConversationSummary = {
  id: string
  title: string
  createdAt: string
  updatedAt: string
  messageCount: number
}

export type ConversationDetail = ConversationSummary & { messages: MessageRecord[] }

const CONVERSATION_TITLE_MAX = 80
const MESSAGE_CONTENT_MAX = 12_000

function mapMessage(row: DeviceRow): MessageRecord {
  return {
    id: String(row.id),
    role: String(row.role) === "assistant" ? "assistant" : "user",
    content: String(row.content),
    backend: row.backend === null || row.backend === undefined ? null : String(row.backend),
    provider: row.provider === null || row.provider === undefined ? null : String(row.provider),
    model: row.model === null || row.model === undefined ? null : String(row.model),
    requestId: row.request_id === null || row.request_id === undefined ? null : String(row.request_id),
    createdAt: iso(row.created_at),
  }
}

export async function listConversations(ownerEmail: string): Promise<ConversationSummary[]> {
  const sql = await db()
  const rows = await sql.query(
    `SELECT c.id, c.title, c.created_at, c.updated_at, COUNT(m.id)::int AS message_count
     FROM fx1_conversations c
     LEFT JOIN fx1_messages m ON m.conversation_id = c.id
     WHERE c.owner_email = $1
     GROUP BY c.id
     ORDER BY c.updated_at DESC
     LIMIT 50`,
    [ownerEmail],
  ) as DeviceRow[]
  return rows.map((row) => ({
    id: String(row.id),
    title: String(row.title),
    createdAt: iso(row.created_at),
    updatedAt: iso(row.updated_at),
    messageCount: Number(row.message_count ?? 0),
  }))
}

export async function createConversation(ownerEmail: string, titleInput: unknown): Promise<ConversationSummary> {
  const sql = await db()
  const title = (typeof titleInput === "string" ? titleInput.trim() : "").slice(0, CONVERSATION_TITLE_MAX) || "New investigation"
  const rows = await sql.query(
    `INSERT INTO fx1_conversations (id, owner_email, title) VALUES ($1, $2, $3)
     RETURNING id, title, created_at, updated_at`,
    [randomUUID(), ownerEmail, title],
  ) as DeviceRow[]
  const row = rows[0]
  return { id: String(row.id), title: String(row.title), createdAt: iso(row.created_at), updatedAt: iso(row.updated_at), messageCount: 0 }
}

export async function getConversation(ownerEmail: string, conversationId: string): Promise<ConversationDetail | null> {
  const sql = await db()
  const conversations = await sql.query(
    `SELECT id, title, created_at, updated_at FROM fx1_conversations WHERE id = $1 AND owner_email = $2`,
    [conversationId, ownerEmail],
  ) as DeviceRow[]
  if (conversations.length === 0) return null
  const messages = await sql.query(
    `SELECT id, role, content, backend, provider, model, request_id, created_at
     FROM fx1_messages WHERE conversation_id = $1 AND owner_email = $2
     ORDER BY created_at ASC LIMIT 200`,
    [conversationId, ownerEmail],
  ) as DeviceRow[]
  const row = conversations[0]
  return {
    id: String(row.id),
    title: String(row.title),
    createdAt: iso(row.created_at),
    updatedAt: iso(row.updated_at),
    messageCount: messages.length,
    messages: messages.map(mapMessage),
  }
}

export async function renameConversation(ownerEmail: string, conversationId: string, titleInput: unknown): Promise<ConversationSummary | null> {
  const title = (typeof titleInput === "string" ? titleInput.trim() : "").slice(0, CONVERSATION_TITLE_MAX)
  if (!title) return null
  const sql = await db()
  const rows = await sql.query(
    `UPDATE fx1_conversations SET title = $1, updated_at = now()
     WHERE id = $2 AND owner_email = $3
     RETURNING id, title, created_at, updated_at, (SELECT count(*)::int FROM fx1_messages WHERE conversation_id = fx1_conversations.id) AS message_count`,
    [title, conversationId, ownerEmail],
  ) as DeviceRow[]
  if (rows.length === 0) return null
  const row = rows[0]
  return { id: String(row.id), title: String(row.title), createdAt: iso(row.created_at), updatedAt: iso(row.updated_at), messageCount: Number(row.message_count ?? 0) }
}

export async function deleteConversation(ownerEmail: string, conversationId: string): Promise<boolean> {
  const sql = await db()
  const rows = await sql.query(
    `DELETE FROM fx1_conversations WHERE id = $1 AND owner_email = $2 RETURNING id`,
    [conversationId, ownerEmail],
  )
  return rows.length > 0
}

export type AppendMessageInput = {
  role: "user" | "assistant"
  content: string
  backend?: string | null
  provider?: string | null
  model?: string | null
  requestId?: string | null
}

export async function appendMessages(
  ownerEmail: string,
  conversationId: string,
  messages: AppendMessageInput[],
): Promise<MessageRecord[] | null> {
  if (messages.length === 0 || messages.length > 4) return null
  const sql = await db()
  const owned = await sql.query(
    `SELECT id FROM fx1_conversations WHERE id = $1 AND owner_email = $2`,
    [conversationId, ownerEmail],
  )
  if (owned.length === 0) return null
  const saved: MessageRecord[] = []
  for (const message of messages) {
    const content = typeof message.content === "string" ? message.content : ""
    if ((message.role !== "user" && message.role !== "assistant") || !content.trim() || content.length > MESSAGE_CONTENT_MAX) return null
  }
  for (const message of messages) {
    const rows = await sql.query(
      `INSERT INTO fx1_messages (id, conversation_id, owner_email, role, content, backend, provider, model, request_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       RETURNING id, role, content, backend, provider, model, request_id, created_at`,
      [
        randomUUID(), conversationId, ownerEmail, message.role, message.content.trim(),
        message.backend?.slice(0, 60) ?? null, message.provider?.slice(0, 80) ?? null,
        message.model?.slice(0, 120) ?? null, message.requestId?.slice(0, 120) ?? null,
      ],
    ) as DeviceRow[]
    saved.push(mapMessage(rows[0]))
  }
  await sql.query(`UPDATE fx1_conversations SET updated_at = now() WHERE id = $1 AND owner_email = $2`, [conversationId, ownerEmail])
  return saved
}

/* -------------------------------------------------- shadowcore diagnostics */

export type ShadowcoreProbeRecord = {
  id: number
  createdAt: string
  state: string
  verifyState: string | null
  statusState: string | null
  learningState: string | null
  durationMs: number | null
  detail: Record<string, unknown>
}

export async function recordShadowcoreProbe(input: {
  state: string
  verifyState?: string | null
  statusState?: string | null
  learningState?: string | null
  durationMs?: number | null
  detail?: Record<string, unknown>
}): Promise<void> {
  const sql = await db()
  await sql.query(
    `INSERT INTO fx1_shadowcore_probes (state, verify_state, status_state, learning_state, duration_ms, detail)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
    [input.state.slice(0, 40), input.verifyState ?? null, input.statusState ?? null, input.learningState ?? null, input.durationMs ?? null, JSON.stringify(input.detail ?? {})],
  )
}

export async function listShadowcoreProbes(limit = 10): Promise<ShadowcoreProbeRecord[]> {
  const sql = await db()
  const bounded = Math.min(Math.max(1, Math.trunc(limit)), 50)
  const rows = await sql.query(
    `SELECT id, created_at, state, verify_state, status_state, learning_state, duration_ms, detail
     FROM fx1_shadowcore_probes ORDER BY id DESC LIMIT $1`,
    [bounded],
  ) as DeviceRow[]
  return rows.map((row) => ({
    id: Number(row.id),
    createdAt: iso(row.created_at),
    state: String(row.state),
    verifyState: row.verify_state === null || row.verify_state === undefined ? null : String(row.verify_state),
    statusState: row.status_state === null || row.status_state === undefined ? null : String(row.status_state),
    learningState: row.learning_state === null || row.learning_state === undefined ? null : String(row.learning_state),
    durationMs: row.duration_ms === null || row.duration_ms === undefined ? null : Number(row.duration_ms),
    detail: asRecord(row.detail),
  }))
}

/* ----------------------------------------------------------- preferences */

export type Preferences = {
  defaultEngine?: "shadowcore" | "openai" | "anthropic" | "gemini" | "ollama"
  voiceOutput?: boolean
}

export async function getPreferences(ownerEmail: string): Promise<Preferences> {
  const sql = await db()
  const rows = await sql.query(`SELECT preferences FROM fx1_preferences WHERE owner_email = $1`, [ownerEmail]) as DeviceRow[]
  return rows.length === 0 ? {} : asRecord(rows[0].preferences) as Preferences
}

export async function savePreferences(ownerEmail: string, input: unknown): Promise<Preferences> {
  const record = input && typeof input === "object" && !Array.isArray(input) ? input as Record<string, unknown> : {}
  const preferences: Preferences = {}
  if (record.defaultEngine === "shadowcore" || record.defaultEngine === "openai" || record.defaultEngine === "anthropic" || record.defaultEngine === "gemini" || record.defaultEngine === "ollama") {
    preferences.defaultEngine = record.defaultEngine
  }
  if (typeof record.voiceOutput === "boolean") preferences.voiceOutput = record.voiceOutput
  const sql = await db()
  await sql.query(
    `INSERT INTO fx1_preferences (owner_email, preferences, updated_at) VALUES ($1, $2::jsonb, now())
     ON CONFLICT (owner_email) DO UPDATE SET preferences = excluded.preferences, updated_at = now()`,
    [ownerEmail, JSON.stringify(preferences)],
  )
  return preferences
}
