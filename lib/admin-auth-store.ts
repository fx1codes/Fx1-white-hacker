import { createRequire } from "node:module"
import { mkdirSync, chmodSync } from "node:fs"
import path from "node:path"

type SqlStatement = {
  get(...values: unknown[]): unknown
  run(...values: unknown[]): { changes: number }
}

type SqliteDatabase = {
  exec(sql: string): void
  prepare(sql: string): SqlStatement
  close(): void
}

const require = createRequire(import.meta.url)
let database: SqliteDatabase | undefined

export function closeAdminAuthStore(): void {
  database?.close()
  database = undefined
}

function configuredPath(): string {
  const configured = process.env.FX1_AUTH_DATABASE_PATH?.trim() ||
    (process.env.NODE_ENV === "test" ? path.join(process.cwd(), ".test-tmp", "admin-auth-test.sqlite") : "")
  if (!configured || !path.isAbsolute(configured)) {
    throw new Error("FX1_AUTH_DATABASE_PATH must be an absolute path on durable local storage.")
  }
  return configured
}

function getDatabase(): SqliteDatabase {
  if (database) return database
  const filename = configuredPath()
  mkdirSync(path.dirname(filename), { recursive: true, mode: 0o700 })
  const { DatabaseSync } = require("node:sqlite") as {
    DatabaseSync: new (filename: string) => SqliteDatabase
  }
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
  `)
  try {
    chmodSync(filename, 0o600)
  } catch {
    // Windows ACLs do not map directly to POSIX mode bits; deployment ACLs
    // must protect the configured directory and database file there.
  }
  database = opened
  return opened
}

export function checkAdminAuthStore(): boolean {
  try {
    getDatabase().prepare("SELECT 1 AS ready").get()
    return true
  } catch {
    return false
  }
}

export function insertAdminSession(sessionIdHash: string, email: string, expiresAt: number): void {
  const db = getDatabase()
  db.prepare("DELETE FROM admin_sessions WHERE expires_at <= ?").run(Math.floor(Date.now() / 1000))
  db.prepare("INSERT INTO admin_sessions (session_id_hash, email, expires_at) VALUES (?, ?, ?)")
    .run(sessionIdHash, email, expiresAt)
}

export function isAdminSessionActive(sessionIdHash: string, email: string, nowSeconds: number): boolean {
  const row = getDatabase().prepare(`
    SELECT 1 AS active FROM admin_sessions
    WHERE session_id_hash = ? AND email = ? AND expires_at > ? AND revoked_at IS NULL
  `).get(sessionIdHash, email, nowSeconds)
  return row !== undefined
}

export function revokeAdminSessionRecord(sessionIdHash: string, nowSeconds: number): void {
  getDatabase().prepare(`
    UPDATE admin_sessions SET revoked_at = ?
    WHERE session_id_hash = ? AND revoked_at IS NULL
  `).run(nowSeconds, sessionIdHash)
}

export function consumeAdminLoginAttempt(nowSeconds: number, windowSeconds: number, maximum: number): boolean {
  const db = getDatabase()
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

export function clearAdminLoginAttempts(): void {
  getDatabase().prepare("DELETE FROM admin_login_throttle WHERE account_key = 'admin'").run()
}
