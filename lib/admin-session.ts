import { createHash, createHmac, randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto"
import {
  clearAdminLoginAttempts,
  consumeAdminLoginAttempt,
  extendAdminSessionRecord,
  findRememberedDeviceById,
  insertAdminSession,
  insertRememberedDevice,
  isAdminSessionActive,
  isAuthStoreConfigured,
  recordAuthEvent,
  revokeAdminSessionRecord,
  revokeRememberedDeviceById as revokeRememberedDeviceRecord,
  revokeRememberedDeviceByTokenHash as revokeRememberedDeviceRecordByTokenHash,
  rotateRememberedDeviceToken,
} from "./admin-auth-store.ts"

import { configuredAdminEmail } from "./admin-identity.ts"
import {
  propagateShadowcoreRevocations,
  recordOwnerSessionRevocation,
  recordRememberedDeviceRevocation,
} from "./shadowcore-revocations.ts"

export { configuredAdminEmail }

export const ADMIN_COOKIE = "fx1_admin_session"
export const REMEMBERED_DEVICE_COOKIE = "fx1_owner_device"
// Owner sessions are rolling: they last a year and every visit, plus the dashboard keep-alive,
// pushes the expiry forward again once less than 30 days remain. Sign-out and revocation still end them immediately.
export const ADMIN_SESSION_SECONDS = 60 * 60 * 24 * 365
export const ADMIN_SESSION_ROLL_WINDOW_SECONDS = 60 * 60 * 24 * 30
export const REMEMBERED_DEVICE_SECONDS = 60 * 60 * 24 * 30
const SCRYPT_N = 16_384
const SCRYPT_R = 8
const SCRYPT_P = 1
const SCRYPT_BYTES = 64
const MAX_LOGIN_ATTEMPTS = 5
const LOGIN_WINDOW_SECONDS = 60
const SCRYPT_PATTERN = /^scrypt\$(\d+)\$(\d+)\$(\d+)\$([A-Za-z0-9_-]{22})\$([A-Za-z0-9_-]{86})$/
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const SECRET_PATTERN = /^[A-Za-z0-9_-]{43}$/

function configuredPassword(): { encodedHash?: string; legacyPassword?: string } | null {
  const encodedHash = process.env.FX1_ADMIN_PASSWORD_HASH?.trim()
  const legacyPassword = process.env.FX1_ADMIN_PASSWORD
  if (encodedHash && SCRYPT_PATTERN.test(encodedHash)) return { encodedHash }
  // The plaintext migration path is development/test only and can never be enabled in production.
  const legacyAllowed = process.env.NODE_ENV !== "production"
  if (legacyAllowed && !encodedHash && legacyPassword && Buffer.byteLength(legacyPassword, "utf8") >= 16) {
    return { legacyPassword }
  }
  return null
}

function sessionSecret(): string | null {
  const value = process.env.FX1_SESSION_SECRET?.trim()
  return value && Buffer.byteLength(value, "utf8") >= 32 ? value : null
}

export async function isAdminAuthConfigured(): Promise<boolean> {
  return Boolean(configuredAdminEmail() && configuredPassword() && sessionSecret() && (await isAuthStoreConfigured()))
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

type SessionPayload = { sid: string; sub: string; role: "admin"; exp: number; did?: string }

function readSignedPayload(token: string | undefined): SessionPayload | null {
  if (!token) return null
  try {
    const [payload, signature, extra] = token.split(".")
    if (!payload || !signature || extra || !SECRET_PATTERN.test(signature)) return null
    const expected = Buffer.from(sign(payload), "base64url")
    const supplied = Buffer.from(signature, "base64url")
    if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) return null
    const decoded: unknown = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"))
    if (typeof decoded !== "object" || decoded === null) return null
    const candidate = decoded as Partial<SessionPayload>
    if (candidate.sub !== configuredAdminEmail() || candidate.role !== "admin" ||
        typeof candidate.sid !== "string" || !SECRET_PATTERN.test(candidate.sid) ||
        typeof candidate.exp !== "number" || !Number.isSafeInteger(candidate.exp)) return null
    if (candidate.did !== undefined && (typeof candidate.did !== "string" || !UUID_PATTERN.test(candidate.did))) return null
    return candidate as SessionPayload
  } catch {
    return null
  }
}

function sessionIdHash(sessionId: string): string {
  return createHash("sha256").update(sessionId, "utf8").digest("hex")
}

function tokenHash(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex")
}

export type AdminSessionOptions = {
  deviceId?: string | null
  userAgent?: string | null
}

export async function createAdminSession(email: string, now = Date.now(), options: AdminSessionOptions = {}): Promise<string> {
  const normalizedEmail = email.trim().toLowerCase()
  const configuredEmail = configuredAdminEmail()
  if (!configuredEmail || normalizedEmail !== configuredEmail) {
    throw new Error("Cannot create a session for an unconfigured administrator.")
  }
  const expiresAt = Math.floor(now / 1000) + ADMIN_SESSION_SECONDS
  const deviceId = options.deviceId && UUID_PATTERN.test(options.deviceId) ? options.deviceId : undefined
  const payload = Buffer.from(JSON.stringify({
    sid: randomBytes(32).toString("base64url"),
    sub: normalizedEmail,
    role: "admin",
    exp: expiresAt,
    ...(deviceId ? { did: deviceId } : {}),
  } satisfies SessionPayload)).toString("base64url")
  const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as SessionPayload
  await insertAdminSession({
    sessionIdHash: sessionIdHash(decoded.sid),
    email: normalizedEmail,
    deviceId: deviceId ?? null,
    expiresAt,
    userAgent: options.userAgent?.slice(0, 400) ?? null,
  })
  return `${payload}.${sign(payload)}`
}

export type AdminSessionDetails = {
  email: string
  expiresAt: number
  deviceId: string | null
  reference: string
}

export async function getAdminSessionDetails(token: string | undefined, now = Date.now()): Promise<AdminSessionDetails | null> {
  const payload = readSignedPayload(token)
  if (!payload || payload.exp <= Math.floor(now / 1000)) return null
  try {
    const hash = sessionIdHash(payload.sid)
    if (!(await isAdminSessionActive(hash, payload.sub, Math.floor(now / 1000)))) return null
    return { email: payload.sub, expiresAt: payload.exp, deviceId: payload.did ?? null, reference: hash.slice(0, 24) }
  } catch {
    return null
  }
}

export async function verifyAdminSession(token: string | undefined, now = Date.now()): Promise<boolean> {
  return (await getAdminSessionDetails(token, now)) !== null
}

export function adminSessionNeedsExtension(expiresAt: number, now = Date.now()): boolean {
  return expiresAt - Math.floor(now / 1000) <= ADMIN_SESSION_ROLL_WINDOW_SECONDS
}

export type AdminSessionRoll = {
  token: string
  email: string
  expiresAt: number
  deviceId: string | null
  reference: string
}

export async function rollAdminSession(token: string | undefined, now = Date.now()): Promise<AdminSessionRoll | null> {
  const payload = readSignedPayload(token)
  const nowSeconds = Math.floor(now / 1000)
  if (!payload || payload.exp <= nowSeconds) return null
  try {
    const hash = sessionIdHash(payload.sid)
    const expiresAt = nowSeconds + ADMIN_SESSION_SECONDS
    if (!(await extendAdminSessionRecord(hash, payload.sub, expiresAt, nowSeconds))) return null
    const nextPayload = Buffer.from(JSON.stringify({
      sid: payload.sid,
      sub: payload.sub,
      role: "admin",
      exp: expiresAt,
      ...(payload.did ? { did: payload.did } : {}),
    } satisfies SessionPayload)).toString("base64url")
    return { token: `${nextPayload}.${sign(nextPayload)}`, email: payload.sub, expiresAt, deviceId: payload.did ?? null, reference: hash.slice(0, 24) }
  } catch {
    return null
  }
}

export async function revokeAdminSession(token: string | undefined, now = Date.now()): Promise<void> {
  const payload = readSignedPayload(token)
  if (!payload) return
  const hash = sessionIdHash(payload.sid)
  const reference = hash.slice(0, 24)
  await revokeAdminSessionRecord(hash, Math.floor(now / 1000))
  await recordOwnerSessionRevocation({
    sessionReference: reference,
    deviceId: payload.did ?? null,
    reason: "owner_session_revoked",
    now,
  }).catch(() => undefined)
  await propagateShadowcoreRevocations({ now: () => now }).catch(() => undefined)
}

export function authenticateAdmin(email: string, password: string): boolean {
  const config = configuredPassword()
  const configuredEmail = configuredAdminEmail()
  if (!config || !configuredEmail || email.trim().toLowerCase() !== configuredEmail || password.length > 256) return false
  return verifyPassword(password, config)
}

export async function checkAdminLoginThrottle(now = Date.now()): Promise<boolean> {
  return consumeAdminLoginAttempt(Math.floor(now / 1000), LOGIN_WINDOW_SECONDS, MAX_LOGIN_ATTEMPTS)
}

export async function clearAdminLoginThrottle(): Promise<void> {
  await clearAdminLoginAttempts()
}

export async function isAdminRequestAuthenticated(request: Request): Promise<boolean> {
  return verifyAdminSession(getAdminSessionToken(request))
}

export function getAdminSessionToken(request: Request): string | undefined {
  return readCookie(request.headers.get("cookie") ?? "", ADMIN_COOKIE)
}

export function getRememberedDeviceToken(request: Request): string | undefined {
  return readCookie(request.headers.get("cookie") ?? "", REMEMBERED_DEVICE_COOKIE)
}

function readCookie(cookieHeader: string, name: string): string | undefined {
  return cookieHeader.split(";").map(part => part.trim())
    .find(part => part.startsWith(`${name}=`))?.slice(name.length + 1)
}

function parseRememberedDeviceToken(token: string | undefined): { id: string; secret: string } | null {
  if (!token) return null
  const [id, secret, extra] = token.split(".")
  if (extra !== undefined || !id || !secret) return null
  if (!UUID_PATTERN.test(id) || !SECRET_PATTERN.test(secret)) return null
  return { id, secret }
}

export async function createRememberedDevice(input: {
  email: string
  label?: string
  userAgent?: string | null
  now?: number
}): Promise<{ id: string; token: string; expiresAt: number }> {
  const now = input.now ?? Date.now()
  const id = randomUUID()
  const token = `${id}.${randomBytes(32).toString("base64url")}`
  const expiresAt = Math.floor(now / 1000) + REMEMBERED_DEVICE_SECONDS
  const label = (input.label?.trim() || "Remembered browser").slice(0, 80)
  await insertRememberedDevice({
    id,
    tokenHash: tokenHash(token),
    email: input.email.trim().toLowerCase(),
    label,
    expiresAt,
    userAgent: input.userAgent?.slice(0, 400) ?? null,
  })
  await recordAuthEvent({
    email: input.email,
    action: "remembered_device_created",
    outcome: "success",
    detail: { deviceId: id, label },
  })
  return { id, token, expiresAt }
}

export async function renewAdminSessionFromRememberedDevice(
  token: string | undefined,
  options: { now?: number; userAgent?: string | null } = {},
): Promise<{ sessionToken: string; deviceToken: string; deviceId: string; email: string; sessionExpiresAt: number } | null> {
  const now = options.now ?? Date.now()
  const configuredEmail = configuredAdminEmail()
  const parsed = parseRememberedDeviceToken(token)
  if (!configuredEmail || !parsed) return null
  try {
    const record = await findRememberedDeviceById(parsed.id)
    if (!record || record.email !== configuredEmail || record.revokedAt !== null) return null
    if (Date.parse(record.expiresAt) <= now) return null
    const expected = Buffer.from(record.tokenHash, "hex")
    const supplied = Buffer.from(tokenHash(token as string), "hex")
    if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) return null

    const rotatedToken = `${record.id}.${randomBytes(32).toString("base64url")}`
    // Compare-and-swap rotation: only one concurrent renewal with this token can consume it.
    const rotated = await rotateRememberedDeviceToken(
      record.id,
      record.tokenHash,
      tokenHash(rotatedToken),
      Math.floor(now / 1000),
    )
    if (!rotated) return null
    const sessionToken = await createAdminSession(configuredEmail, now, {
      deviceId: record.id,
      userAgent: options.userAgent ?? record.userAgent,
    })
    await recordAuthEvent({
      email: configuredEmail,
      action: "session_renewed",
      outcome: "success",
      detail: { deviceId: record.id },
    })
    return {
      sessionToken,
      deviceToken: rotatedToken,
      deviceId: record.id,
      email: configuredEmail,
      sessionExpiresAt: Math.floor(now / 1000) + ADMIN_SESSION_SECONDS,
    }
  } catch {
    return null
  }
}

export async function revokeRememberedDeviceByToken(token: string | undefined, now = Date.now()): Promise<boolean> {
  const parsed = parseRememberedDeviceToken(token)
  if (!parsed) return false
  try {
    // Compare-and-swap revocation prevents a stale token from revoking a rotated device.
    const revoked = await revokeRememberedDeviceRecordByTokenHash(
      parsed.id,
      tokenHash(token as string),
      Math.floor(now / 1000),
    )
    if (revoked) {
      await recordAuthEvent({
        email: configuredAdminEmail(),
        action: "remembered_device_revoked",
        outcome: "success",
        detail: { deviceId: parsed.id, source: "token" },
      })
      await recordRememberedDeviceRevocation({
        deviceId: parsed.id,
        reason: "remembered_device_revoked_by_token",
        now,
      }).catch(() => undefined)
      await propagateShadowcoreRevocations({ now: () => now }).catch(() => undefined)
    }
    return revoked
  } catch {
    return false
  }
}

export async function revokeRememberedDeviceById(id: string, now = Date.now()): Promise<boolean> {
  if (!UUID_PATTERN.test(id)) return false
  const revoked = await revokeRememberedDeviceRecord(id, Math.floor(now / 1000))
  if (revoked) {
    await recordAuthEvent({
      email: configuredAdminEmail(),
      action: "remembered_device_revoked",
      outcome: "success",
      detail: { deviceId: id, source: "administration" },
    })
    await recordRememberedDeviceRevocation({
      deviceId: id,
      reason: "remembered_device_revoked_by_owner",
      now,
    }).catch(() => undefined)
    await propagateShadowcoreRevocations({ now: () => now }).catch(() => undefined)
  }
  return revoked
}

export { recordAuthEvent }
