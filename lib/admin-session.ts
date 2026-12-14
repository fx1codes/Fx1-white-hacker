import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto"
import {
  checkAdminAuthStore,
  clearAdminLoginAttempts,
  consumeAdminLoginAttempt,
  insertAdminSession,
  isAdminSessionActive,
  revokeAdminSessionRecord,
} from "./admin-auth-store.ts"

export const ADMIN_EMAIL = (process.env.FX1_ADMIN_EMAIL || "fx1faucet@gmail.com").trim().toLowerCase()
export const ADMIN_COOKIE = "fx1_admin_session"
export const ADMIN_SESSION_SECONDS = 60 * 60 * 12
const SCRYPT_N = 16_384
const SCRYPT_R = 8
const SCRYPT_P = 1
const SCRYPT_BYTES = 64
const MAX_LOGIN_ATTEMPTS = 5
const LOGIN_WINDOW_SECONDS = 60
const SCRYPT_PATTERN = /^scrypt\$(\d+)\$(\d+)\$(\d+)\$([A-Za-z0-9_-]{22})\$([A-Za-z0-9_-]{86})$/

function configuredPassword(): { encodedHash?: string; legacyPassword?: string } | null {
  const encodedHash = process.env.FX1_ADMIN_PASSWORD_HASH?.trim()
  const legacyPassword = process.env.FX1_ADMIN_PASSWORD
  if (encodedHash && SCRYPT_PATTERN.test(encodedHash)) return { encodedHash }
  if (!encodedHash && legacyPassword && Buffer.byteLength(legacyPassword, "utf8") >= 16) {
    return { legacyPassword }
  }
  return null
}

function sessionSecret(): string | null {
  const value = process.env.FX1_SESSION_SECRET?.trim()
  return value && Buffer.byteLength(value, "utf8") >= 32 ? value : null
}

export function isAdminAuthConfigured(): boolean {
  return Boolean(configuredPassword() && sessionSecret() && checkAdminAuthStore())
}

export function hashAdminPassword(password: string, salt = randomBytes(16)): string {
  if (Buffer.byteLength(password, "utf8") < 16) throw new Error("Administrator password must contain at least 16 bytes.")
  const derived = scryptSync(password, salt, SCRYPT_BYTES, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: 64 * 1024 * 1024 })
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString("base64url")}$${derived.toString("base64url")}`
}

function verifyPassword(password: string, config: NonNullable<ReturnType<typeof configuredPassword>>): boolean {
  if (config.legacyPassword !== undefined) {
    const supplied = Buffer.from(password, "utf8")
    const expected = Buffer.from(config.legacyPassword, "utf8")
    return supplied.length === expected.length && timingSafeEqual(supplied, expected)
  }
  const match = config.encodedHash ? SCRYPT_PATTERN.exec(config.encodedHash) : null
  if (!match) return false
  const [, nValue, rValue, pValue, saltText, hashText] = match
  const n = Number(nValue)
  const r = Number(rValue)
  const p = Number(pValue)
  if (n !== SCRYPT_N || r !== SCRYPT_R || p !== SCRYPT_P) return false
  try {
    const salt = Buffer.from(saltText, "base64url")
    const expected = Buffer.from(hashText, "base64url")
    if (salt.length !== 16 || expected.length !== SCRYPT_BYTES) return false
    const actual = scryptSync(password, salt, expected.length, { N: n, r, p, maxmem: 64 * 1024 * 1024 })
    return timingSafeEqual(actual, expected)
  } catch {
    return false
  }
}

function sign(payload: string): string {
  const secret = sessionSecret()
  if (!secret) throw new Error("FX1_SESSION_SECRET must contain at least 32 bytes.")
  return createHmac("sha256", secret).update(payload).digest("base64url")
}

type SessionPayload = { sid: string; sub: string; role: "admin"; exp: number }

function readSignedPayload(token: string | undefined): SessionPayload | null {
  if (!token) return null
  try {
    const [payload, signature, extra] = token.split(".")
    if (!payload || !signature || extra || !/^[A-Za-z0-9_-]{43}$/.test(signature)) return null
    const expected = Buffer.from(sign(payload), "base64url")
    const supplied = Buffer.from(signature, "base64url")
    if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) return null
    const decoded: unknown = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"))
    if (typeof decoded !== "object" || decoded === null) return null
    const candidate = decoded as Partial<SessionPayload>
    if (candidate.sub !== ADMIN_EMAIL || candidate.role !== "admin" ||
        typeof candidate.sid !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(candidate.sid) ||
        typeof candidate.exp !== "number" || !Number.isSafeInteger(candidate.exp)) return null
    return candidate as SessionPayload
  } catch {
    return null
  }
}

function sessionIdHash(sessionId: string): string {
  return createHash("sha256").update(sessionId, "utf8").digest("hex")
}

export function createAdminSession(email: string, now = Date.now()): string {
  const normalizedEmail = email.trim().toLowerCase()
  if (normalizedEmail !== ADMIN_EMAIL) throw new Error("Cannot create a session for an unconfigured administrator.")
  const expiresAt = Math.floor(now / 1000) + ADMIN_SESSION_SECONDS
  const payload = Buffer.from(JSON.stringify({
    sid: randomBytes(32).toString("base64url"),
    sub: normalizedEmail,
    role: "admin",
    exp: expiresAt,
  } satisfies SessionPayload)).toString("base64url")
  const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as SessionPayload
  insertAdminSession(sessionIdHash(decoded.sid), normalizedEmail, expiresAt)
  return `${payload}.${sign(payload)}`
}

export function verifyAdminSession(token: string | undefined, now = Date.now()): boolean {
  const payload = readSignedPayload(token)
  if (!payload || payload.exp <= Math.floor(now / 1000)) return false
  try {
    return isAdminSessionActive(sessionIdHash(payload.sid), payload.sub, Math.floor(now / 1000))
  } catch {
    return false
  }
}

export function revokeAdminSession(token: string | undefined, now = Date.now()): void {
  const payload = readSignedPayload(token)
  if (!payload) return
  revokeAdminSessionRecord(sessionIdHash(payload.sid), Math.floor(now / 1000))
}

export function authenticateAdmin(email: string, password: string): boolean {
  const config = configuredPassword()
  if (!isAdminAuthConfigured() || !config || email.trim().toLowerCase() !== ADMIN_EMAIL || password.length > 256) return false
  return verifyPassword(password, config)
}

export function checkAdminLoginThrottle(now = Date.now()): boolean {
  return consumeAdminLoginAttempt(Math.floor(now / 1000), LOGIN_WINDOW_SECONDS, MAX_LOGIN_ATTEMPTS)
}

export function clearAdminLoginThrottle(): void {
  clearAdminLoginAttempts()
}

export function isAdminRequestAuthenticated(request: Request): boolean {
  return verifyAdminSession(getAdminSessionToken(request))
}

export function getAdminSessionToken(request: Request): string | undefined {
  const cookieHeader = request.headers.get("cookie") ?? ""
  return cookieHeader.split(";").map(part => part.trim())
    .find(part => part.startsWith(`${ADMIN_COOKIE}=`))?.slice(ADMIN_COOKIE.length + 1)
}
