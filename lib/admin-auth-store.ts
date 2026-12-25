import { randomUUID } from "node:crypto"
import { mkdirSync, chmodSync } from "node:fs"
import path from "node:path"
import { ensureWorkstationSchema, getDatabase, getDatabaseUrl, type SqlClient } from "./db.ts"

/**
 * Owner-authentication persistence.
 *
 * Two adapters share one contract:
 *  - Neon Postgres (preferred; required for serverless/multi-instance hosting)
 *  - SQLite on local durable storage (single-host deployments and the unit tests)
 *
 * The SQLite adapter is selected whenever FX1_AUTH_DATABASE_PATH is set, so the
 * existing single-host recipe and its tests keep working unchanged.
 */

type SqlStatement = {
  get(...values: unknown[]): unknown
  all(...values: unknown[]): unknown[]
  run(...values: unknown[]): { changes: number }
}

type SqliteDatabase = {
  exec(sql: string): void
  prepare(sql: string): SqlStatement
  close(): void
}

type SqliteBuiltin = {
  DatabaseSync: new (filename: string) => SqliteDatabase
}

// process.getBuiltinModule avoids bundlers rewriting `require("node:sqlite")` into an unusable stub.
function loadSqliteBuiltin(): SqliteBuiltin {
  const getBuiltinModule = (process as unknown as { getBuiltinModule?: (id: string) => unknown }).getBuiltinModule
  const builtin = typeof getBuiltinModule === "function" ? getBuiltinModule("node:sqlite") : undefined
  if (!builtin || typeof (builtin as Partial<SqliteBuiltin>).DatabaseSync !== "function") {
    throw new Error("node:sqlite is not available in this Node.js runtime.")
  }
  return builtin as SqliteBuiltin
}

let sqliteDatabase: SqliteDatabase | undefined

export type AdminSessionRecord = {
  reference: string
  email: string
  deviceId: string | null
  createdAt: string
  expiresAt: string
  lastSeenAt: string
  userAgent: string | null
}

export type RememberedDeviceRecord = {
  id: string
  tokenHash: string
  email: string
  label: string
  createdAt: string
  lastUsedAt: string | null
  expiresAt: string
  revokedAt: string | null
  userAgent: string | null
}

export type AuthEventRecord = {
  id: number
  createdAt: string
  email: string | null
  action: string
  outcome: string
  detail: Record<string, unknown>
}

export function closeAdminAuthStore(): void {
  sqliteDatabase?.close()
  sqliteDatabase = undefined
}

function sqlitePath(): string {
  const configured = process.env.FX1_AUTH_DATABASE_PATH?.trim() ||
    (process.env.NODE_ENV === "test" ? path.join(process.cwd(), ".test-tmp", "admin-auth-test.sqlite") : "")
  if (!configured || !path.isAbsolute(configured)) {
    throw new Error("FX1_AUTH_DATABASE_PATH must be an absolute path on durable local storage.")
  }
  return configured
}

function usesSqlite(): boolean {
  return Boolean(process.env.FX1_AUTH_DATABASE_PATH?.trim())
}

function sqlite(): SqliteDatabase {
  if (sqliteDatabase) return sqliteDatabase
  const filename = sqlitePath()
  mkdirSync(path.dirname(filename), { recursive: true, mode: 0o700 })
  const { DatabaseSync } = loadSqliteBuiltin()
  const opened = new DatabaseSync(filename)
  opened.exec("PRAGMA busy_timeout = 5000; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")
  opened.exec(`
    CREATE TABLE IF NOT EXISTS admin_sessions (
      session_id_hash TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS admin_sessions_expiry_idx ON admin_sessions(expires_at);
    CREATE TABLE IF NOT EXISTS admin_login_throttle (
      account_key TEXT PRIMARY KEY,
      window_started_at INTEGER NOT NULL,
      attempts INTEGER NOT NULL CHECK (attempts >= 0)
    );
    CREATE TABLE IF NOT EXISTS fx1_remembered_devices_sqlite (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL,
      label TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      last_used_at INTEGER,
      expires_at INTEGER NOT NULL,
      revoked_at INTEGER,
      user_agent TEXT
    );
    CREATE TABLE IF NOT EXISTS fx1_owner_auth_events_sqlite (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      created_at INTEGER NOT NULL,
      email TEXT,
      action TEXT NOT NULL,
      outcome TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '{}'
    );
    CREATE TABLE IF NOT EXISTS fx1_shadowcore_revocations_sqlite (
      id TEXT PRIMARY KEY,
      idempotency_key TEXT NOT NULL UNIQUE,
      created_at INTEGER NOT NULL,
      subject_type TEXT NOT NULL,
      session_ref TEXT,
      device_id TEXT,
      account_id TEXT,
      reason TEXT NOT NULL,
      revoked_at TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      attempts INTEGER NOT NULL DEFAULT 0,
      last_attempt_at INTEGER,
      last_error TEXT,
      delivered_at INTEGER
    );
  `)
  for (const column of ["device_id TEXT", "created_at INTEGER", "last_seen_at INTEGER", "user_agent TEXT"]) {
    try {
      opened.exec(`ALTER TABLE admin_sessions ADD COLUMN ${column}`)
    } catch {
      // Column already exists on upgraded databases.
    }
  }
  try {
    chmodSync(filename, 0o600)
  } catch {
    // Windows ACLs do not map directly to POSIX mode bits; deployment ACLs
    // must protect the configured directory and database file there.
  }
  sqliteDatabase = opened
  return opened
}

async function pg(): Promise<SqlClient> {
  await ensureWorkstationSchema()
  return getDatabase()
}

function iso(value: unknown): string {
  if (value instanceof Date) return value.toISOString()
  if (typeof value === "string") return new Date(value).toISOString()
  if (typeof value === "number") return new Date(value).toISOString()
  return new Date(0).toISOString()
}

function isoOrNull(value: unknown): string | null {
  return value === null || value === undefined ? null : iso(value)
}

/** SQLite keeps Unix seconds; convert explicitly so they are not read as milliseconds. */
function isoSeconds(value: unknown): string {
  return new Date(Number(value) * 1000).toISOString()
}

function isoSecondsOrNull(value: unknown): string | null {
  return value === null || value === undefined ? null : isoSeconds(value)
}

function jsonObject(value: unknown): Record<string, unknown> {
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

export async function isAuthStoreConfigured(): Promise<boolean> {
  if (usesSqlite()) {
    try {
      sqlite().prepare("SELECT 1 AS ready").get()
      return true
    } catch {
      return false
    }
  }
  if (!getDatabaseUrl()) return false
  try {
    await ensureWorkstationSchema()
    await getDatabase().query("SELECT 1 AS ready")
    return true
  } catch {
    return false
  }
}

export async function insertAdminSession(input: {
  sessionIdHash: string
  email: string
  deviceId: string | null
  expiresAt: number
  userAgent: string | null
}): Promise<void> {
  const nowSeconds = Math.floor(Date.now() / 1000)
  if (usesSqlite()) {
    const db = sqlite()
    db.prepare("DELETE FROM admin_sessions WHERE expires_at <= ?").run(nowSeconds)
    db.prepare(
      "INSERT INTO admin_sessions (session_id_hash, email, device_id, created_at, last_seen_at, expires_at, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).run(input.sessionIdHash, input.email, input.deviceId, nowSeconds, nowSeconds, input.expiresAt, input.userAgent)
    return
  }
  const sql = await pg()
  await sql.query("DELETE FROM fx1_owner_sessions WHERE expires_at < now() - interval '7 days'")
  await sql.query(
    `INSERT INTO fx1_owner_sessions (session_id_hash, email, device_id, expires_at, user_agent)
     VALUES ($1, $2, $3, to_timestamp($4), $5)`,
    [input.sessionIdHash, input.email, input.deviceId, input.expiresAt, input.userAgent],
  )
}

export async function isAdminSessionActive(sessionIdHash: string, email: string, nowSeconds: number): Promise<boolean> {
  if (usesSqlite()) {
    return sqlite().prepare(`
      SELECT 1 AS active FROM admin_sessions
      WHERE session_id_hash = ? AND email = ? AND expires_at > ? AND revoked_at IS NULL
    `).get(sessionIdHash, email, nowSeconds) !== undefined
  }
  const sql = await pg()
  const rows = await sql.query(
    `SELECT 1 AS active FROM fx1_owner_sessions
     WHERE session_id_hash = $1 AND email = $2 AND expires_at > to_timestamp($3) AND revoked_at IS NULL`,
    [sessionIdHash, email, nowSeconds],
  )
  return rows.length > 0
}

export async function extendAdminSessionRecord(sessionIdHash: string, email: string, expiresAt: number, nowSeconds: number): Promise<boolean> {
  if (usesSqlite()) {
    const result = sqlite().prepare(`
      UPDATE admin_sessions SET expires_at = ?, last_seen_at = ?
      WHERE session_id_hash = ? AND email = ? AND expires_at > ? AND revoked_at IS NULL
    `).run(expiresAt, nowSeconds, sessionIdHash, email, nowSeconds)
    return result.changes > 0
  }
  const sql = await pg()
  const rows = await sql.query(
    `UPDATE fx1_owner_sessions SET expires_at = to_timestamp($1), last_seen_at = to_timestamp($2)
     WHERE session_id_hash = $3 AND email = $4 AND expires_at > to_timestamp($2) AND revoked_at IS NULL
     RETURNING session_id_hash`,
    [expiresAt, nowSeconds, sessionIdHash, email],
  )
  return rows.length > 0
}

export async function revokeAdminSessionRecord(sessionIdHash: string, nowSeconds: number): Promise<void> {
  if (usesSqlite()) {
    sqlite().prepare(`
      UPDATE admin_sessions SET revoked_at = ?
      WHERE session_id_hash = ? AND revoked_at IS NULL
    `).run(nowSeconds, sessionIdHash)
    return
  }
  const sql = await pg()
  await sql.query(
    "UPDATE fx1_owner_sessions SET revoked_at = to_timestamp($1) WHERE session_id_hash = $2 AND revoked_at IS NULL",
    [nowSeconds, sessionIdHash],
  )
}

export async function touchAdminSession(sessionIdHash: string): Promise<void> {
  if (usesSqlite()) {
    sqlite().prepare("UPDATE admin_sessions SET last_seen_at = ? WHERE session_id_hash = ?")
      .run(Math.floor(Date.now() / 1000), sessionIdHash)
    return
  }
  const sql = await pg()
  await sql.query("UPDATE fx1_owner_sessions SET last_seen_at = now() WHERE session_id_hash = $1", [sessionIdHash])
}

export async function consumeAdminLoginAttempt(nowSeconds: number, windowSeconds: number, maximum: number): Promise<boolean> {
  if (usesSqlite()) {
    const db = sqlite()
    db.exec("BEGIN IMMEDIATE")
    try {
      const row = db.prepare(`
        SELECT window_started_at, attempts FROM admin_login_throttle WHERE account_key = 'admin'
      `).get() as { window_started_at: number; attempts: number } | undefined
      if (!row || nowSeconds - row.window_started_at >= windowSeconds || nowSeconds < row.window_started_at) {
        db.prepare(`
          INSERT INTO admin_login_throttle (account_key, window_started_at, attempts)
          VALUES ('admin', ?, 1)
          ON CONFLICT(account_key) DO UPDATE SET window_started_at = excluded.window_started_at, attempts = 1
        `).run(nowSeconds)
        db.exec("COMMIT")
        return true
      }
      if (row.attempts >= maximum) {
        db.exec("COMMIT")
        return false
      }
      db.prepare("UPDATE admin_login_throttle SET attempts = attempts + 1 WHERE account_key = 'admin'").run()
      db.exec("COMMIT")
      return true
    } catch (error) {
      try { db.exec("ROLLBACK") } catch { /* keep original store failure */ }
      throw error
    }
  }
  const sql = await pg()
  const windowStart = nowSeconds - windowSeconds
  const rows = await sql.query(
    `INSERT INTO fx1_owner_login_throttle (account_key, window_started_at, attempts)
     VALUES ('admin', $1, 1)
     ON CONFLICT (account_key) DO UPDATE SET
       window_started_at = CASE
         WHEN fx1_owner_login_throttle.window_started_at <= $2 OR fx1_owner_login_throttle.window_started_at > $1
           THEN $1 ELSE fx1_owner_login_throttle.window_started_at END,
       attempts = CASE
         WHEN fx1_owner_login_throttle.window_started_at <= $2 OR fx1_owner_login_throttle.window_started_at > $1
           THEN 1 ELSE fx1_owner_login_throttle.attempts + 1 END
     WHERE fx1_owner_login_throttle.window_started_at <= $2
        OR fx1_owner_login_throttle.window_started_at > $1
        OR fx1_owner_login_throttle.attempts < $3
     RETURNING attempts`,
    [nowSeconds, windowStart, maximum],
  )
  return rows.length > 0
}

export async function clearAdminLoginAttempts(): Promise<void> {
  if (usesSqlite()) {
    sqlite().prepare("DELETE FROM admin_login_throttle WHERE account_key = 'admin'").run()
    return
  }
  const sql = await pg()
  await sql.query("DELETE FROM fx1_owner_login_throttle WHERE account_key = 'admin'")
}

export async function insertRememberedDevice(input: {
  id: string
  tokenHash: string
  email: string
  label: string
  expiresAt: number
  userAgent: string | null
}): Promise<void> {
  if (usesSqlite()) {
    sqlite().prepare(`
      INSERT INTO fx1_remembered_devices_sqlite (id, token_hash, email, label, created_at, expires_at, user_agent)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(input.id, input.tokenHash, input.email, input.label, Math.floor(Date.now() / 1000), input.expiresAt, input.userAgent)
    return
  }
  const sql = await pg()
  await sql.query(
    `INSERT INTO fx1_remembered_devices (id, token_hash, email, label, expires_at, user_agent)
     VALUES ($1, $2, $3, $4, to_timestamp($5), $6)`,
    [input.id, input.tokenHash, input.email, input.label, input.expiresAt, input.userAgent],
  )
}

export async function findRememberedDeviceById(id: string): Promise<RememberedDeviceRecord | null> {
  if (usesSqlite()) {
    const row = sqlite().prepare(`
      SELECT id, token_hash, email, label, created_at, last_used_at, expires_at, revoked_at, user_agent
      FROM fx1_remembered_devices_sqlite WHERE id = ?
    `).get(id) as Record<string, unknown> | undefined
    if (!row) return null
    return {
      id: String(row.id),
      tokenHash: String(row.token_hash),
      email: String(row.email),
      label: String(row.label),
      createdAt: isoSeconds(row.created_at),
      lastUsedAt: isoSecondsOrNull(row.last_used_at),
      expiresAt: isoSeconds(row.expires_at),
      revokedAt: isoSecondsOrNull(row.revoked_at),
      userAgent: row.user_agent === null ? null : String(row.user_agent),
    }
  }
  const sql = await pg()
  const rows = await sql.query(
    `SELECT id, token_hash, email, label, created_at, last_used_at, expires_at, revoked_at, user_agent
     FROM fx1_remembered_devices WHERE id = $1`,
    [id],
  )
  const row = rows[0] as Record<string, unknown> | undefined
  if (!row) return null
  return {
    id: String(row.id),
    tokenHash: String(row.token_hash),
    email: String(row.email),
    label: String(row.label),
    createdAt: iso(row.created_at),
    lastUsedAt: isoOrNull(row.last_used_at),
    expiresAt: iso(row.expires_at),
    revokedAt: isoOrNull(row.revoked_at),
    userAgent: row.user_agent === null || row.user_agent === undefined ? null : String(row.user_agent),
  }
}

export async function rotateRememberedDeviceToken(
  id: string,
  expectedTokenHash: string,
  nextTokenHash: string,
  nowSeconds: number,
): Promise<boolean> {
  if (usesSqlite()) {
    const result = sqlite().prepare(`
      UPDATE fx1_remembered_devices_sqlite
      SET token_hash = ?, last_used_at = ?
      WHERE id = ? AND token_hash = ? AND revoked_at IS NULL AND expires_at > ?
    `).run(nextTokenHash, nowSeconds, id, expectedTokenHash, nowSeconds)
    return result.changes > 0
  }
  const sql = await pg()
  const rows = await sql.query(
    `UPDATE fx1_remembered_devices
     SET token_hash = $1, last_used_at = to_timestamp($2)
     WHERE id = $3 AND token_hash = $4 AND revoked_at IS NULL AND expires_at > to_timestamp($2)
     RETURNING id`,
    [nextTokenHash, nowSeconds, id, expectedTokenHash],
  )
  return rows.length > 0
}

export async function revokeRememberedDeviceByTokenHash(
  id: string,
  expectedTokenHash: string,
  nowSeconds: number,
): Promise<boolean> {
  if (usesSqlite()) {
    const result = sqlite().prepare(`
      UPDATE fx1_remembered_devices_sqlite SET revoked_at = ?
      WHERE id = ? AND token_hash = ? AND revoked_at IS NULL
    `).run(nowSeconds, id, expectedTokenHash)
    return result.changes > 0
  }
  const sql = await pg()
  const rows = await sql.query(
    `UPDATE fx1_remembered_devices SET revoked_at = to_timestamp($1)
     WHERE id = $2 AND token_hash = $3 AND revoked_at IS NULL
     RETURNING id`,
    [nowSeconds, id, expectedTokenHash],
  )
  return rows.length > 0
}

export async function revokeRememberedDeviceById(id: string, nowSeconds: number): Promise<boolean> {
  if (usesSqlite()) {
    const result = sqlite().prepare(
      "UPDATE fx1_remembered_devices_sqlite SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
    ).run(nowSeconds, id)
    return result.changes > 0
  }
  const sql = await pg()
  const rows = await sql.query(
    "UPDATE fx1_remembered_devices SET revoked_at = to_timestamp($1) WHERE id = $2 AND revoked_at IS NULL RETURNING id",
    [nowSeconds, id],
  )
  return rows.length > 0
}

export async function listRememberedDevices(email: string): Promise<RememberedDeviceRecord[]> {
  if (usesSqlite()) {
    const rows = sqlite().prepare(`
      SELECT id, token_hash, email, label, created_at, last_used_at, expires_at, revoked_at, user_agent
      FROM fx1_remembered_devices_sqlite WHERE email = ? ORDER BY created_at DESC LIMIT 50
    `).all(email) as Array<Record<string, unknown>>
    return rows.map((row) => ({
      id: String(row.id),
      tokenHash: String(row.token_hash),
      email: String(row.email),
      label: String(row.label),
      createdAt: isoSeconds(row.created_at),
      lastUsedAt: isoSecondsOrNull(row.last_used_at),
      expiresAt: isoSeconds(row.expires_at),
      revokedAt: isoSecondsOrNull(row.revoked_at),
      userAgent: row.user_agent === null ? null : String(row.user_agent),
    }))
  }
  const sql = await pg()
  const rows = await sql.query(
    `SELECT id, token_hash, email, label, created_at, last_used_at, expires_at, revoked_at, user_agent
     FROM fx1_remembered_devices WHERE email = $1 ORDER BY created_at DESC LIMIT 50`,
    [email],
  ) as Array<Record<string, unknown>>
  return rows.map((row) => ({
    id: String(row.id),
    tokenHash: String(row.token_hash),
    email: String(row.email),
    label: String(row.label),
    createdAt: iso(row.created_at),
    lastUsedAt: isoOrNull(row.last_used_at),
    expiresAt: iso(row.expires_at),
    revokedAt: isoOrNull(row.revoked_at),
    userAgent: row.user_agent === null || row.user_agent === undefined ? null : String(row.user_agent),
  }))
}

export async function listAdminSessions(email: string, nowSeconds: number): Promise<AdminSessionRecord[]> {
  if (usesSqlite()) {
    const rows = sqlite().prepare(`
      SELECT session_id_hash, email, device_id, created_at, expires_at, last_seen_at, user_agent
      FROM admin_sessions
      WHERE email = ? AND expires_at > ? AND revoked_at IS NULL
      ORDER BY COALESCE(created_at, 0) DESC LIMIT 50
    `).all(email, nowSeconds) as Array<Record<string, unknown>>
    return rows.map((row) => ({
      reference: String(row.session_id_hash).slice(0, 24),
      email: String(row.email),
      deviceId: row.device_id === null || row.device_id === undefined ? null : String(row.device_id),
      createdAt: isoSeconds(row.created_at ?? 0),
      expiresAt: isoSeconds(row.expires_at),
      lastSeenAt: isoSeconds(row.last_seen_at ?? row.created_at ?? 0),
      userAgent: row.user_agent === null || row.user_agent === undefined ? null : String(row.user_agent),
    }))
  }
  const sql = await pg()
  const rows = await sql.query(
    `SELECT session_id_hash, email, device_id, created_at, expires_at, last_seen_at, user_agent
     FROM fx1_owner_sessions
     WHERE email = $1 AND expires_at > to_timestamp($2) AND revoked_at IS NULL
     ORDER BY created_at DESC LIMIT 50`,
    [email, nowSeconds],
  ) as Array<Record<string, unknown>>
  return rows.map((row) => ({
    reference: String(row.session_id_hash).slice(0, 24),
    email: String(row.email),
    deviceId: row.device_id === null || row.device_id === undefined ? null : String(row.device_id),
    createdAt: iso(row.created_at),
    expiresAt: iso(row.expires_at),
    lastSeenAt: iso(row.last_seen_at),
    userAgent: row.user_agent === null || row.user_agent === undefined ? null : String(row.user_agent),
  }))
}

export async function revokeAdminSessionsByReference(email: string, reference: string, nowSeconds: number): Promise<boolean> {
  if (!/^[0-9a-f]{24}$/.test(reference)) return false
  if (usesSqlite()) {
    const result = sqlite().prepare(`
      UPDATE admin_sessions SET revoked_at = ?
      WHERE email = ? AND revoked_at IS NULL AND substr(session_id_hash, 1, 24) = ?
    `).run(nowSeconds, email, reference)
    return result.changes > 0
  }
  const sql = await pg()
  const rows = await sql.query(
    `UPDATE fx1_owner_sessions SET revoked_at = to_timestamp($1)
     WHERE email = $2 AND revoked_at IS NULL AND left(session_id_hash, 24) = $3
     RETURNING session_id_hash`,
    [nowSeconds, email, reference],
  )
  return rows.length > 0
}

export async function revokeOtherAdminSessions(email: string, keepSessionReference: string | null, nowSeconds: number): Promise<string[]> {
  if (usesSqlite()) {
    const db = sqlite()
    const rows = keepSessionReference
      ? db.prepare(`
          SELECT substr(session_id_hash, 1, 24) AS reference FROM admin_sessions
          WHERE email = ? AND revoked_at IS NULL AND expires_at > ? AND substr(session_id_hash, 1, 24) <> ?
        `).all(email, nowSeconds, keepSessionReference) as Array<Record<string, unknown>>
      : db.prepare(`
          SELECT substr(session_id_hash, 1, 24) AS reference FROM admin_sessions
          WHERE email = ? AND revoked_at IS NULL AND expires_at > ?
        `).all(email, nowSeconds) as Array<Record<string, unknown>>
    if (keepSessionReference) {
      db.prepare(`
        UPDATE admin_sessions SET revoked_at = ?
        WHERE email = ? AND revoked_at IS NULL AND expires_at > ? AND substr(session_id_hash, 1, 24) <> ?
      `).run(nowSeconds, email, nowSeconds, keepSessionReference)
    } else {
      db.prepare(`
        UPDATE admin_sessions SET revoked_at = ?
        WHERE email = ? AND revoked_at IS NULL AND expires_at > ?
      `).run(nowSeconds, email, nowSeconds)
    }
    return rows.map((row) => String(row.reference))
  }
  const sql = await pg()
  const rows = keepSessionReference
    ? await sql.query(
        `UPDATE fx1_owner_sessions SET revoked_at = to_timestamp($1)
         WHERE email = $2 AND revoked_at IS NULL AND expires_at > to_timestamp($1) AND left(session_id_hash, 24) <> $3
         RETURNING left(session_id_hash, 24) AS reference`,
        [nowSeconds, email, keepSessionReference],
      )
    : await sql.query(
        `UPDATE fx1_owner_sessions SET revoked_at = to_timestamp($1)
         WHERE email = $2 AND revoked_at IS NULL AND expires_at > to_timestamp($1)
         RETURNING left(session_id_hash, 24) AS reference`,
        [nowSeconds, email],
      )
  return (rows as Array<Record<string, unknown>>).map((row) => String(row.reference))
}

export type ShadowcoreRevocationRecord = {
  id: string
  idempotencyKey: string
  createdAt: string
  subjectType: "owner_session" | "remembered_device" | "device"
  sessionRef: string | null
  deviceId: string | null
  accountId: string | null
  reason: string
  revokedAt: string
  status: "pending" | "delivered" | "failed"
  attempts: number
  lastAttemptAt: string | null
  lastError: string | null
  deliveredAt: string | null
}

function mapShadowcoreRevocation(row: Record<string, unknown>, seconds = false): ShadowcoreRevocationRecord {
  const toIso = seconds ? isoSeconds : iso
  const toIsoOrNull = seconds ? isoSecondsOrNull : isoOrNull
  return {
    id: String(row.id),
    idempotencyKey: String(row.idempotency_key),
    createdAt: toIso(row.created_at),
    subjectType: String(row.subject_type) as ShadowcoreRevocationRecord["subjectType"],
    sessionRef: row.session_ref === null || row.session_ref === undefined ? null : String(row.session_ref),
    deviceId: row.device_id === null || row.device_id === undefined ? null : String(row.device_id),
    accountId: row.account_id === null || row.account_id === undefined ? null : String(row.account_id),
    reason: String(row.reason),
    revokedAt: iso(String(row.revoked_at)),
    status: String(row.status) as ShadowcoreRevocationRecord["status"],
    attempts: Number(row.attempts ?? 0),
    lastAttemptAt: toIsoOrNull(row.last_attempt_at),
    lastError: row.last_error === null || row.last_error === undefined ? null : String(row.last_error),
    deliveredAt: toIsoOrNull(row.delivered_at),
  }
}

const REVOCATION_COLUMNS = "id, idempotency_key, created_at, subject_type, session_ref, device_id, account_id, reason, revoked_at, status, attempts, last_attempt_at, last_error, delivered_at"

export async function enqueueShadowcoreRevocation(input: {
  idempotencyKey: string
  subjectType: ShadowcoreRevocationRecord["subjectType"]
  sessionRef: string | null
  deviceId: string | null
  accountId: string | null
  reason: string
  revokedAt: number
}): Promise<{ record: ShadowcoreRevocationRecord; created: boolean }> {
  const id = randomUUID()
  const revokedIso = new Date(input.revokedAt).toISOString()
  if (usesSqlite()) {
    const db = sqlite()
    const result = db.prepare(`
      INSERT INTO fx1_shadowcore_revocations_sqlite
        (id, idempotency_key, created_at, subject_type, session_ref, device_id, account_id, reason, revoked_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(idempotency_key) DO NOTHING
    `).run(
      id,
      input.idempotencyKey,
      Math.floor(Date.now() / 1000),
      input.subjectType,
      input.sessionRef,
      input.deviceId,
      input.accountId,
      input.reason.slice(0, 200),
      revokedIso,
    )
    const row = db.prepare(
      `SELECT ${REVOCATION_COLUMNS} FROM fx1_shadowcore_revocations_sqlite WHERE idempotency_key = ?`,
    ).get(input.idempotencyKey) as Record<string, unknown>
    return { record: mapShadowcoreRevocation(row, true), created: result.changes > 0 }
  }
  const sql = await pg()
  const inserted = await sql.query(
    `INSERT INTO fx1_shadowcore_revocations
       (id, idempotency_key, subject_type, session_ref, device_id, account_id, reason, revoked_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, to_timestamp($8))
     ON CONFLICT (idempotency_key) DO NOTHING
     RETURNING id`,
    [
      id,
      input.idempotencyKey,
      input.subjectType,
      input.sessionRef,
      input.deviceId,
      input.accountId,
      input.reason.slice(0, 200),
      Math.floor(input.revokedAt / 1000),
    ],
  )
  const rows = await sql.query(
    `SELECT ${REVOCATION_COLUMNS} FROM fx1_shadowcore_revocations WHERE idempotency_key = $1`,
    [input.idempotencyKey],
  )
  return { record: mapShadowcoreRevocation(rows[0] as Record<string, unknown>), created: inserted.length > 0 }
}

export async function listShadowcoreRevocations(limit = 50): Promise<ShadowcoreRevocationRecord[]> {
  const bounded = Math.min(Math.max(1, Math.trunc(limit)), 200)
  if (usesSqlite()) {
    const rows = sqlite().prepare(
      `SELECT ${REVOCATION_COLUMNS} FROM fx1_shadowcore_revocations_sqlite ORDER BY created_at DESC LIMIT ?`,
    ).all(bounded) as Array<Record<string, unknown>>
    return rows.map((row) => mapShadowcoreRevocation(row, true))
  }
  const sql = await pg()
  const rows = await sql.query(
    `SELECT ${REVOCATION_COLUMNS} FROM fx1_shadowcore_revocations ORDER BY created_at DESC LIMIT $1`,
    [bounded],
  ) as Array<Record<string, unknown>>
  return rows.map((row) => mapShadowcoreRevocation(row))
}

export async function listPendingShadowcoreRevocations(limit = 20): Promise<ShadowcoreRevocationRecord[]> {
  const bounded = Math.min(Math.max(1, Math.trunc(limit)), 100)
  if (usesSqlite()) {
    const rows = sqlite().prepare(
      `SELECT ${REVOCATION_COLUMNS} FROM fx1_shadowcore_revocations_sqlite
       WHERE status = 'pending' ORDER BY created_at ASC LIMIT ?`,
    ).all(bounded) as Array<Record<string, unknown>>
    return rows.map((row) => mapShadowcoreRevocation(row, true))
  }
  const sql = await pg()
  const rows = await sql.query(
    `SELECT ${REVOCATION_COLUMNS} FROM fx1_shadowcore_revocations
     WHERE status = 'pending' ORDER BY created_at ASC LIMIT $1`,
    [bounded],
  ) as Array<Record<string, unknown>>
  return rows.map((row) => mapShadowcoreRevocation(row))
}

export async function markShadowcoreRevocationAttempt(
  id: string,
  outcome: { status: "pending" | "delivered" | "failed"; error: string | null },
  nowSeconds: number,
): Promise<void> {
  if (usesSqlite()) {
    sqlite().prepare(`
      UPDATE fx1_shadowcore_revocations_sqlite
      SET status = ?, attempts = attempts + 1, last_attempt_at = ?, last_error = ?,
          delivered_at = CASE WHEN ? = 'delivered' THEN ? ELSE delivered_at END
      WHERE id = ?
    `).run(outcome.status, nowSeconds, outcome.error?.slice(0, 300) ?? null, outcome.status, nowSeconds, id)
    return
  }
  const sql = await pg()
  await sql.query(
    `UPDATE fx1_shadowcore_revocations
     SET status = $1, attempts = attempts + 1, last_attempt_at = to_timestamp($2), last_error = $3,
         delivered_at = CASE WHEN $1 = 'delivered' THEN to_timestamp($2) ELSE delivered_at END
     WHERE id = $4`,
    [outcome.status, nowSeconds, outcome.error?.slice(0, 300) ?? null, id],
  )
}

export async function recordAuthEvent(event: {
  email: string | null
  action: string
  outcome: string
  detail?: Record<string, unknown>
}): Promise<void> {
  const detail = event.detail ?? {}
  if (usesSqlite()) {
    sqlite().prepare(
      "INSERT INTO fx1_owner_auth_events_sqlite (created_at, email, action, outcome, detail) VALUES (?, ?, ?, ?, ?)",
    ).run(Math.floor(Date.now() / 1000), event.email, event.action, event.outcome, JSON.stringify(detail))
    return
  }
  const sql = await pg()
  await sql.query(
    "INSERT INTO fx1_owner_auth_events (email, action, outcome, detail) VALUES ($1, $2, $3, $4::jsonb)",
    [event.email, event.action, event.outcome, JSON.stringify(detail)],
  )
}

export async function listAuthEvents(limit = 50): Promise<AuthEventRecord[]> {
  const bounded = Math.min(Math.max(1, Math.trunc(limit)), 200)
  if (usesSqlite()) {
    const rows = sqlite().prepare(
      "SELECT id, created_at, email, action, outcome, detail FROM fx1_owner_auth_events_sqlite ORDER BY id DESC LIMIT ?",
    ).all(bounded) as Array<Record<string, unknown>>
    return rows.map((row) => ({
      id: Number(row.id),
      createdAt: isoSeconds(row.created_at),
      email: row.email === null ? null : String(row.email),
      action: String(row.action),
      outcome: String(row.outcome),
      detail: jsonObject(row.detail),
    }))
  }
  const sql = await pg()
  const rows = await sql.query(
    `SELECT id, created_at, email, action, outcome, detail
     FROM fx1_owner_auth_events ORDER BY id DESC LIMIT $1`,
    [bounded],
  ) as Array<Record<string, unknown>>
  return rows.map((row) => ({
    id: Number(row.id),
    createdAt: iso(row.created_at),
    email: row.email === null || row.email === undefined ? null : String(row.email),
    action: String(row.action),
    outcome: String(row.outcome),
    detail: jsonObject(row.detail),
  }))
}
