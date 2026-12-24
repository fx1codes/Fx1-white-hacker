import { randomUUID } from "node:crypto"
import { ensureWorkstationSchema, getDatabase, isDatabaseConfigured, type SqlClient } from "./db.ts"
import {
  PAIRING_MAX_ATTEMPTS,
  PAIRING_TTL_SECONDS,
  generatePairingCode,
  hashPairingCode,
  isDeviceKey,
  pairingCodeMatches,
  validateDeviceInput,
  validateDevicePublicKey,
  type DeviceInput,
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

export async function revokeDevice(
  ownerEmail: string,
  deviceId: string,
): Promise<{ ok: true; device: DeviceRecord } | { ok: false; error: string; status?: number }> {
  const sql = await db()
  const rows = await sql.query(
    `UPDATE fx1_devices
     SET status = 'revoked', revoked_at = now(), permission_profile = 'none', updated_at = now()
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
  return { ok: true, device: mapDevice(rows[0]) }
}

export type EnrollmentResult =
  | { ok: true; deviceId: string; status: "paired"; pairedAt: string }
  | { ok: false; reason: "invalid_request" | "invalid_or_expired_code" | "rate_limited" | "already_paired" }

/**
 * Device-side enrollment. The device proves possession of the short-lived pairing
 * code that the owner generated for its device key. Enrollment only reaches the
 * `paired` state; authorization stays an explicit owner action.
 */
export async function enrollDevice(input: unknown): Promise<EnrollmentResult> {
  const record = input && typeof input === "object" && !Array.isArray(input) ? input as Record<string, unknown> : null
  if (!record || !isDeviceKey(record.deviceKey) || typeof record.pairingCode !== "string") {
    return { ok: false, reason: "invalid_request" }
  }
  const publicKey = validateDevicePublicKey(record.publicKey)
  if (!publicKey.ok) return { ok: false, reason: "invalid_request" }
  const osVersion = typeof record.osVersion === "string" ? record.osVersion.trim().slice(0, 60) : ""

  const sql = await db()
  const devices = await sql.query(
    `SELECT id, status FROM fx1_devices WHERE device_key = $1`,
    [record.deviceKey],
  ) as DeviceRow[]
  if (devices.length === 0) return { ok: false, reason: "invalid_or_expired_code" }
  const device = devices[0]
  if (String(device.status) === "revoked") return { ok: false, reason: "invalid_or_expired_code" }
  if (String(device.status) !== "awaiting_pairing") return { ok: false, reason: "already_paired" }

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

  const updated = await sql.query(
    `UPDATE fx1_devices
     SET status = 'paired', paired_at = now(), last_seen_at = now(), updated_at = now(),
         public_key = COALESCE($1, public_key),
         os_version = CASE WHEN $2 <> '' THEN $2 ELSE os_version END
     WHERE id = $3 AND status = 'awaiting_pairing'
     RETURNING id, paired_at`,
    [publicKey.value, osVersion, String(device.id)],
  ) as DeviceRow[]
  await sql.query(`UPDATE fx1_device_pairing_challenges SET consumed_at = now() WHERE id = $1`, [challengeId])
  if (updated.length === 0) return { ok: false, reason: "already_paired" }
  return { ok: true, deviceId: String(updated[0].id), status: "paired", pairedAt: iso(updated[0].paired_at) }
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
