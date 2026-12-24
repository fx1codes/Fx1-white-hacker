import { neon, type NeonQueryFunction } from "@neondatabase/serverless"
import { WORKSTATION_SCHEMA } from "./schema.ts"

export type SqlClient = NeonQueryFunction<false, false>

export class DatabaseNotConfiguredError extends Error {
  constructor() {
    super("The WHITE HACKER database is not configured on this deployment.")
    this.name = "DatabaseNotConfiguredError"
  }
}

if (typeof window !== "undefined") {
  throw new Error("The WHITE HACKER database client is server-only.")
}

/** Pooled Neon URLs first; never the *_NO_SSL variants. */
export function getDatabaseUrl(env: NodeJS.ProcessEnv = process.env): string | null {
  const candidates = [
    env.POSTGRES_URL,
    env.DATABASE_URL,
    env.DATABASE_URL_UNPOOLED,
    env.POSTGRES_URL_NON_POOLING,
  ]
  for (const candidate of candidates) {
    const value = candidate?.trim()
    if (value && !value.includes("sslmode=disable")) return value
  }
  return null
}

export function isDatabaseConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  return getDatabaseUrl(env) !== null
}

let cachedClient: { url: string; sql: SqlClient } | null = null
let schemaReady: { url: string; promise: Promise<void> } | null = null

export function getDatabase(): SqlClient {
  const url = getDatabaseUrl()
  if (!url) throw new DatabaseNotConfiguredError()
  if (cachedClient?.url === url) return cachedClient.sql
  const sql = neon(url)
  cachedClient = { url, sql }
  return sql
}

export async function ensureWorkstationSchema(): Promise<void> {
  const url = getDatabaseUrl()
  if (!url) throw new DatabaseNotConfiguredError()
  if (schemaReady?.url === url) return schemaReady.promise
  const sql = neon(url)
  const promise = (async () => {
    for (const statement of WORKSTATION_SCHEMA) {
      await sql.query(statement)
    }
  })()
  schemaReady = { url, promise }
  try {
    await promise
  } catch (error) {
    if (schemaReady?.promise === promise) schemaReady = null
    throw error
  }
}

/** Resets cached clients — used by tests and scripts, never by request handlers. */
export function resetDatabaseClient(): void {
  cachedClient = null
  schemaReady = null
}
