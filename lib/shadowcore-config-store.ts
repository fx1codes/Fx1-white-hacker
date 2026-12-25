import { mkdirSync, chmodSync } from "node:fs"
import { createHash } from "node:crypto"
import path from "node:path"
import { ensureWorkstationSchema, getDatabase, getDatabaseUrl, isDatabaseConfigured } from "./db.ts"
import {
  SHADOWCORE_CONFIG_STORE_ID,
  decryptPortalShadowcoreValues,
  encryptPortalShadowcoreValues,
  evaluateShadowcoreConfig,
  pickPortalShadowcoreValues,
  type ShadowcoreConfigEnvironment,
  type ShadowcoreConfigEvaluation,
  type ShadowcorePortalValues,
} from "./shadowcore-config.ts"

if (typeof window !== "undefined") {
  throw new Error("The SHADOWCORE configuration store is server-only.")
}

/**
 * Encrypted portal configuration persistence.
 *
 * Two adapters share one contract:
 *  - Neon Postgres (fx1_shadowcore_config) for serverless / multi-instance hosting
 *  - SQLite on FX1_AUTH_DATABASE_PATH (single-host deployments and unit tests)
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

type SqliteBuiltin = { DatabaseSync: new (filename: string) => SqliteDatabase }

function loadSqliteBuiltin(): SqliteBuiltin {
  const getBuiltinModule = (process as unknown as { getBuiltinModule?: (id: string) => unknown }).getBuiltinModule
  const builtin = typeof getBuiltinModule === "function" ? getBuiltinModule("node:sqlite") : undefined
  if (!builtin || typeof (builtin as Partial<SqliteBuiltin>).DatabaseSync !== "function") {
    throw new Error("node:sqlite is not available in this Node.js runtime.")
  }
  return builtin as SqliteBuiltin
}

let sqliteDatabase: SqliteDatabase | undefined

/** Test helper: closes the cached SQLite handle. */
export function closeShadowcoreConfigStore(): void {
  sqliteDatabase?.close()
  sqliteDatabase = undefined
}

function sqliteConfig(): SqliteDatabase | null {
  const filename = process.env.FX1_AUTH_DATABASE_PATH?.trim()
  if (!filename || !path.isAbsolute(filename)) return null
  if (sqliteDatabase) return sqliteDatabase
  mkdirSync(path.dirname(filename), { recursive: true, mode: 0o700 })
  const { DatabaseSync } = loadSqliteBuiltin()
  const opened = new DatabaseSync(filename)
  opened.exec("PRAGMA busy_timeout = 5000; PRAGMA synchronous = FULL;")
  opened.exec(`
    CREATE TABLE IF NOT EXISTS fx1_shadowcore_config_sqlite (
      id TEXT PRIMARY KEY,
      encrypted_values TEXT NOT NULL,
      iv TEXT NOT NULL,
      auth_tag TEXT NOT NULL,
      updated_at INTEGER NOT NULL,
      updated_by TEXT
    );
  `)
  try {
    chmodSync(filename, 0o600)
  } catch {
    // ACL-based filesystems do not map POSIX mode bits.
  }
  sqliteDatabase = opened
  return opened
}

export type PortalConfigReason =
  | "session_secret_missing"
  | "database_not_configured"
  | "decryption_failed"
  | "database_error"

export type PortalConfigSnapshot = {
  available: boolean
  configured: boolean
  reason: PortalConfigReason | null
  values: ShadowcorePortalValues | null
  updatedAt: string | null
  updatedBy: string | null
}

const CACHE_TTL_MS = 5_000
let cache: { key: string; at: number; snapshot: PortalConfigSnapshot } | null = null

/** Test-only cache reset. */
export function resetShadowcorePortalConfigCache(): void {
  cache = null
}

function unavailable(reason: PortalConfigReason): PortalConfigSnapshot {
  return { available: false, configured: false, reason, values: null, updatedAt: null, updatedBy: null }
}

function sessionSecret(): string | undefined {
  return process.env.FX1_SESSION_SECRET
}

function cacheKeyFor(storageIdentity: string, secret: string): string {
  return createHash("sha256").update(`shadowcore-portal-config\0${storageIdentity}\0${secret}`, "utf8").digest("hex")
}

function iso(value: unknown): string | null {
  if (value instanceof Date) return value.toISOString()
  if (typeof value === "number" && Number.isFinite(value)) return new Date(value).toISOString()
  if (typeof value === "string" && value) {
    const parsed = new Date(value)
    return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString()
  }
  return null
}

function snapshotFromRow(row: Record<string, unknown>, secret: string): PortalConfigSnapshot {
  const values = decryptPortalShadowcoreValues(
    {
      ciphertext: String(row.encrypted_values ?? ""),
      iv: String(row.iv ?? ""),
      tag: String(row.auth_tag ?? ""),
    },
    secret,
  )
  const updatedAt = iso(row.updated_at)
  const updatedBy = typeof row.updated_by === "string" ? row.updated_by : null
  return values
    ? { available: true, configured: true, reason: null, values, updatedAt, updatedBy }
    : { available: true, configured: false, reason: "decryption_failed", values: null, updatedAt, updatedBy }
}

/**
 * Reads the encrypted portal-saved SHADOWCORE configuration. Returns an
 * unavailable snapshot instead of throwing when the database or encryption
 * key is missing, so callers can fall back to environment-only configuration.
 */
export async function readPortalShadowcoreConfig(
  env: ShadowcoreConfigEnvironment & Record<string, string | undefined> = process.env,
): Promise<PortalConfigSnapshot> {
  const secret = env.FX1_SESSION_SECRET ?? sessionSecret()
  if (!secret) return unavailable("session_secret_missing")

  const sqlite = sqliteConfig()
  const storageIdentity = sqlite
    ? `sqlite:${process.env.FX1_AUTH_DATABASE_PATH ?? ""}`
    : isDatabaseConfigured(env as NodeJS.ProcessEnv)
      ? getDatabaseUrl(env as NodeJS.ProcessEnv) ?? ""
      : null
  if (!storageIdentity) return unavailable("database_not_configured")

  const key = cacheKeyFor(storageIdentity, secret)
  if (cache && cache.key === key && Date.now() - cache.at < CACHE_TTL_MS) return cache.snapshot

  try {
    let snapshot: PortalConfigSnapshot
    if (sqlite) {
      const row = sqlite
        .prepare("SELECT encrypted_values, iv, auth_tag, updated_at, updated_by FROM fx1_shadowcore_config_sqlite WHERE id = ?")
        .get(SHADOWCORE_CONFIG_STORE_ID) as Record<string, unknown> | undefined
      snapshot = row
        ? snapshotFromRow(row, secret)
        : { available: true, configured: false, reason: null, values: null, updatedAt: null, updatedBy: null }
    } else {
      await ensureWorkstationSchema()
      const sql = getDatabase()
      const rows = await sql.query(
        `SELECT encrypted_values, iv, auth_tag, updated_at, updated_by
           FROM fx1_shadowcore_config
          WHERE id = $1`,
        [SHADOWCORE_CONFIG_STORE_ID],
      )
      const row = rows[0] as Record<string, unknown> | undefined
      snapshot = row
        ? snapshotFromRow(row, secret)
        : { available: true, configured: false, reason: null, values: null, updatedAt: null, updatedBy: null }
    }
    cache = { key, at: Date.now(), snapshot }
    return snapshot
  } catch {
    return unavailable("database_error")
  }
}

export type PortalConfigWriteResult =
  | { ok: true; updatedAt: string; updatedBy: string }
  | { ok: false; reason: "session_secret_missing" | "database_not_configured" | "database_error" }

/** Encrypts and upserts the portal-saved values. Values are never logged or returned. */
export async function writePortalShadowcoreConfig(
  values: ShadowcorePortalValues,
  actorEmail: string,
  env: ShadowcoreConfigEnvironment & Record<string, string | undefined> = process.env,
): Promise<PortalConfigWriteResult> {
  const secret = env.FX1_SESSION_SECRET ?? sessionSecret()
  if (!secret) return { ok: false, reason: "session_secret_missing" }
  const sqlite = sqliteConfig()
  if (!sqlite && !isDatabaseConfigured(env as NodeJS.ProcessEnv)) {
    return { ok: false, reason: "database_not_configured" }
  }
  const picked = pickPortalShadowcoreValues(values)
  const encrypted = encryptPortalShadowcoreValues(picked, secret)
  if (!encrypted) return { ok: false, reason: "session_secret_missing" }
  try {
    if (sqlite) {
      const updatedAt = Date.now()
      sqlite
        .prepare(
          `INSERT INTO fx1_shadowcore_config_sqlite (id, encrypted_values, iv, auth_tag, updated_at, updated_by)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             encrypted_values = excluded.encrypted_values,
             iv = excluded.iv,
             auth_tag = excluded.auth_tag,
             updated_at = excluded.updated_at,
             updated_by = excluded.updated_by`,
        )
        .run(SHADOWCORE_CONFIG_STORE_ID, encrypted.ciphertext, encrypted.iv, encrypted.tag, updatedAt, actorEmail)
      resetShadowcorePortalConfigCache()
      return { ok: true, updatedAt: new Date(updatedAt).toISOString(), updatedBy: actorEmail }
    }
    await ensureWorkstationSchema()
    const sql = getDatabase()
    const rows = await sql.query(
      `INSERT INTO fx1_shadowcore_config (id, encrypted_values, iv, auth_tag, updated_at, updated_by)
       VALUES ($1, $2, $3, $4, now(), $5)
       ON CONFLICT (id) DO UPDATE
         SET encrypted_values = EXCLUDED.encrypted_values,
             iv = EXCLUDED.iv,
             auth_tag = EXCLUDED.auth_tag,
             updated_at = now(),
             updated_by = EXCLUDED.updated_by
       RETURNING updated_at`,
      [SHADOWCORE_CONFIG_STORE_ID, encrypted.ciphertext, encrypted.iv, encrypted.tag, actorEmail],
    )
    resetShadowcorePortalConfigCache()
    const updatedAt = iso((rows[0] as Record<string, unknown> | undefined)?.updated_at) ?? new Date().toISOString()
    return { ok: true, updatedAt, updatedBy: actorEmail }
  } catch {
    return { ok: false, reason: "database_error" }
  }
}

export async function deletePortalShadowcoreConfig(
  env: ShadowcoreConfigEnvironment & Record<string, string | undefined> = process.env,
): Promise<{ ok: true } | { ok: false; reason: "database_not_configured" | "database_error" }> {
  const sqlite = sqliteConfig()
  if (!sqlite && !isDatabaseConfigured(env as NodeJS.ProcessEnv)) {
    return { ok: false, reason: "database_not_configured" }
  }
  try {
    if (sqlite) {
      sqlite.prepare("DELETE FROM fx1_shadowcore_config_sqlite WHERE id = ?").run(SHADOWCORE_CONFIG_STORE_ID)
    } else {
      await ensureWorkstationSchema()
      const sql = getDatabase()
      await sql.query(`DELETE FROM fx1_shadowcore_config WHERE id = $1`, [SHADOWCORE_CONFIG_STORE_ID])
    }
    resetShadowcorePortalConfigCache()
    return { ok: true }
  } catch {
    return { ok: false, reason: "database_error" }
  }
}

export type EffectiveShadowcoreConfig = {
  evaluation: ShadowcoreConfigEvaluation
  portal: PortalConfigSnapshot
}

/** Environment variables are authoritative; portal values fill fields the environment leaves empty. */
export async function getEffectiveShadowcoreConfig(
  env: ShadowcoreConfigEnvironment & Record<string, string | undefined> = process.env,
): Promise<EffectiveShadowcoreConfig> {
  const portal = await readPortalShadowcoreConfig(env)
  return {
    portal,
    evaluation: evaluateShadowcoreConfig(env, portal.values ?? {}),
  }
}
