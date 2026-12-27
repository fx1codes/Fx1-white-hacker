import { createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import {
  FRESH_AUTH_PURPOSES,
  OWNER_FRESH_AUTH_TTL_SECONDS,
  OWNER_REAUTH_HEADER,
  isFreshAuthPurpose,
  type FreshAuthPurpose,
} from "./owner-fresh-auth-shared.ts"

/**
 * Fresh (step-up) owner authorization grants.
 *
 * A grant is issued only after the owner re-enters the owner password for a
 * specific sensitive purpose. It is a short-lived HMAC-SHA256 token bound to the
 * verified session reference and the exact purpose, so a grant obtained for one
 * operation cannot authorize another.
 */

if (typeof window !== "undefined") {
  throw new Error("Owner fresh authorization is server-only.")
}

const GRANT_PREFIX = "fx1rea1"
const SESSION_REF_PATTERN = /^[0-9a-f]{24}$/
const JTI_PATTERN = /^[A-Za-z0-9_-]{16,64}$/
const CLOCK_SKEW_SECONDS = 5
const SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{43}$/

export type FreshAuthEnvironment = {
  [name: string]: string | undefined
  FX1_SESSION_SECRET?: string
}

export type FreshAuthGrantClaims = {
  v: 1
  ref: string
  purpose: FreshAuthPurpose
  iat: number
  exp: number
  jti: string
}

function sessionSecret(env: FreshAuthEnvironment): string | null {
  const value = env.FX1_SESSION_SECRET?.trim()
  return value && Buffer.byteLength(value, "utf8") >= 32 ? value : null
}

function sign(payload: string, secret: string): string {
  return createHmac("sha256", secret).update(`fx1-owner-reauth-v1\n${payload}`, "utf8").digest("base64url")
}

export type IssueFreshAuthGrantInput = {
  sessionReference: string
  purpose: FreshAuthPurpose
  now?: number
  ttlSeconds?: number
  jti?: string
}

export type FreshAuthGrant = {
  grant: string
  claims: FreshAuthGrantClaims
}

export function issueOwnerFreshAuthGrant(
  input: IssueFreshAuthGrantInput,
  options: { env?: FreshAuthEnvironment } = {},
): FreshAuthGrant | null {
  const secret = sessionSecret(options.env ?? process.env)
  if (!secret) return null
  if (!SESSION_REF_PATTERN.test(input.sessionReference)) return null
  if (!isFreshAuthPurpose(input.purpose)) return null
  const ttlSeconds = input.ttlSeconds ?? OWNER_FRESH_AUTH_TTL_SECONDS
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > OWNER_FRESH_AUTH_TTL_SECONDS) return null
  const jti = input.jti ?? randomBytes(18).toString("base64url")
  if (!JTI_PATTERN.test(jti)) return null
  const issuedAt = Math.floor((input.now ?? Date.now()) / 1000)
  const claims: FreshAuthGrantClaims = {
    v: 1,
    ref: input.sessionReference,
    purpose: input.purpose,
    iat: issuedAt,
    exp: issuedAt + ttlSeconds,
    jti,
  }
  const payload = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url")
  return { grant: `${GRANT_PREFIX}.${payload}.${sign(payload, secret)}`, claims }
}

export function parseOwnerFreshAuthGrant(token: string | undefined): FreshAuthGrantClaims | null {
  if (!token || token.length > 1_024) return null
  const [prefix, payload, signature, extra] = token.split(".")
  if (extra !== undefined || prefix !== GRANT_PREFIX || !payload || !signature) return null
  if (!SIGNATURE_PATTERN.test(signature)) return null
  try {
    const decoded: unknown = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"))
    if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) return null
    const claims = decoded as Partial<FreshAuthGrantClaims>
    if (claims.v !== 1) return null
    if (typeof claims.ref !== "string" || !SESSION_REF_PATTERN.test(claims.ref)) return null
    if (!isFreshAuthPurpose(claims.purpose)) return null
    if (typeof claims.iat !== "number" || !Number.isSafeInteger(claims.iat)) return null
    if (typeof claims.exp !== "number" || !Number.isSafeInteger(claims.exp)) return null
    if (claims.exp <= claims.iat || claims.exp - claims.iat > OWNER_FRESH_AUTH_TTL_SECONDS) return null
    if (typeof claims.jti !== "string" || !JTI_PATTERN.test(claims.jti)) return null
    return claims as FreshAuthGrantClaims
  } catch {
    return null
  }
}

function verifySingleOwnerFreshAuthGrant(
  token: string,
  options: {
    sessionReference: string
    purpose: FreshAuthPurpose
    now?: number
    secret: string
  },
): FreshAuthGrantClaims | null {
  const claims = parseOwnerFreshAuthGrant(token)
  if (!claims) return null
  const parts = token.split(".")
  if (parts.length !== 3 || !parts[1] || !parts[2]) return null
  try {
    const expected = Buffer.from(sign(parts[1], options.secret), "base64url")
    const supplied = Buffer.from(parts[2], "base64url")
    if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) return null
  } catch {
    return null
  }
  const nowSeconds = Math.floor((options.now ?? Date.now()) / 1000)
  if (claims.iat > nowSeconds + CLOCK_SKEW_SECONDS) return null
  if (claims.exp <= nowSeconds) return null
  if (claims.ref !== options.sessionReference) return null
  if (claims.purpose !== options.purpose) return null
  return claims
}

const MAX_GRANTS_PER_HEADER = 4

/**
 * The X-FX1-Owner-Reauth header may carry one grant or a comma-separated list
 * of grants, so a single request that changes two separately gated settings
 * (for example the engine URL and the learning:delete permission) can present
 * one grant per purpose. Each candidate is still verified for the exact session
 * reference and purpose; grants for other purposes are ignored.
 */
export function verifyOwnerFreshAuthGrant(
  token: string | undefined,
  options: {
    sessionReference: string
    purpose: FreshAuthPurpose
    now?: number
    env?: FreshAuthEnvironment
  },
): FreshAuthGrantClaims | null {
  if (!token) return null
  const secret = sessionSecret(options.env ?? process.env)
  if (!secret) return null
  const candidates = token
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .slice(0, MAX_GRANTS_PER_HEADER)
  for (const candidate of candidates) {
    const claims = verifySingleOwnerFreshAuthGrant(candidate, {
      sessionReference: options.sessionReference,
      purpose: options.purpose,
      now: options.now,
      secret,
    })
    if (claims) return claims
  }
  return null
}

export function readOwnerFreshAuthToken(request: Request): string | null {
  const value = request.headers.get(OWNER_REAUTH_HEADER)?.trim()
  return value && value.length > 0 ? value : null
}

export function isFreshAuthPurposeValue(value: unknown): value is FreshAuthPurpose {
  return isFreshAuthPurpose(value)
}

export { FRESH_AUTH_PURPOSES, OWNER_FRESH_AUTH_TTL_SECONDS }
export type { FreshAuthPurpose }
