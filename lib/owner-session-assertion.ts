import { createPrivateKey, createPublicKey, randomUUID, sign, verify, type KeyObject } from "node:crypto"

/**
 * WHITE HACKER -> SHADOWCORE HEART owner-session assertion.
 *
 * The assertion is short-lived, signed with the WHITE HACKER Ed25519 service
 * key, and bound to the nonce of the service request it accompanies so it
 * cannot be replayed on another request. SHADOWCORE HEART validates the
 * signature, the bound service request, the owner session mapping and the
 * revocation state before granting a privileged scope.
 */
export const OWNER_SESSION_ASSERTION_VERSION = "FX1-OWNER-SESSION-V1"
export const OWNER_ASSERTION_HEADER = "X-FX1-Owner-Assertion"
export const OWNER_ASSERTION_DEFAULT_TTL_SECONDS = 60
export const OWNER_ASSERTION_MAX_TTL_SECONDS = 120
export const OWNER_SESSION_REVOCATION_PATH = "/api/integrations/white-hacker/v1/owner/session/revocations"

export const OWNER_SESSION_SCOPES = [
  "brain:query",
  "learning:read",
  "learning:write",
  "learning:review",
  "learning:delete",
  "observations:write",
  "feedback:write",
  "devices:read",
  "devices:manage",
] as const
export type OwnerSessionScope = (typeof OWNER_SESSION_SCOPES)[number]

const SERVICE_ID = "white-hacker"
const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,128}$/
const SESSION_REF_PATTERN = /^[0-9a-f]{24}$/
const ACCOUNT_ID_PATTERN = /^fx1_[a-f0-9]{64}$/
const DEVICE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
const JTI_PATTERN = /^[A-Za-z0-9_-]{16,64}$/
const CLOCK_SKEW_SECONDS = 10

export type OwnerAssertionEnvironment = {
  [name: string]: string | undefined
  SHADOWCORE_SERVICE_KEY_ID?: string
  SHADOWCORE_SERVICE_PRIVATE_KEY?: string
}

type SigningConfiguration = { keyId: string; privateKey: KeyObject }

function loadSigningConfiguration(env: OwnerAssertionEnvironment): SigningConfiguration | null {
  const keyId = env.SHADOWCORE_SERVICE_KEY_ID?.trim()
  const privateKeyValue = env.SHADOWCORE_SERVICE_PRIVATE_KEY
  if (!keyId || !KEY_ID_PATTERN.test(keyId) || !privateKeyValue) return null
  try {
    const privateKey = createPrivateKey(privateKeyValue.replace(/\\n/g, "\n"))
    if (privateKey.type !== "private" || privateKey.asymmetricKeyType !== "ed25519") return null
    return { keyId, privateKey }
  } catch {
    return null
  }
}

export type OwnerSessionContext = {
  sessionReference: string
  accountId: string
  deviceId: string
}

export type OwnerSessionAssertionInput = OwnerSessionContext & {
  scopes: readonly OwnerSessionScope[]
  requestNonce: string
  now?: number
  ttlSeconds?: number
  jti?: string
}

export type OwnerSessionAssertionClaims = {
  version: typeof OWNER_SESSION_ASSERTION_VERSION
  serviceId: typeof SERVICE_ID
  keyId: string
  sessionRef: string
  accountId: string
  deviceId: string
  scopes: OwnerSessionScope[]
  requestNonce: string
  issuedAt: number
  expiresAt: number
  jti: string
}

export function canonicalizeOwnerSessionAssertion(claims: OwnerSessionAssertionClaims): Buffer {
  return Buffer.from(JSON.stringify([
    claims.version,
    claims.serviceId,
    claims.keyId,
    claims.sessionRef,
    claims.accountId,
    claims.deviceId,
    claims.scopes.join(","),
    claims.requestNonce,
    String(claims.issuedAt),
    String(claims.expiresAt),
    claims.jti,
  ]), "utf8")
}

function validScopes(value: readonly string[]): value is readonly OwnerSessionScope[] {
  return value.length > 0 &&
    value.every((scope) => (OWNER_SESSION_SCOPES as readonly string[]).includes(scope)) &&
    new Set(value).size === value.length
}

export function isOwnerSessionScope(value: unknown): value is OwnerSessionScope {
  return typeof value === "string" && (OWNER_SESSION_SCOPES as readonly string[]).includes(value)
}

export function createOwnerSessionAssertion(
  input: OwnerSessionAssertionInput,
  options: { env?: OwnerAssertionEnvironment } = {},
): { token: string; claims: OwnerSessionAssertionClaims } | null {
  const config = loadSigningConfiguration(options.env ?? process.env)
  if (!config) return null
  if (!SESSION_REF_PATTERN.test(input.sessionReference)) return null
  if (!ACCOUNT_ID_PATTERN.test(input.accountId)) return null
  if (!DEVICE_ID_PATTERN.test(input.deviceId)) return null
  if (!NONCE_PATTERN.test(input.requestNonce)) return null
  if (!validScopes(input.scopes)) return null
  const ttlSeconds = input.ttlSeconds ?? OWNER_ASSERTION_DEFAULT_TTL_SECONDS
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > OWNER_ASSERTION_MAX_TTL_SECONDS) return null
  const jti = input.jti ?? randomUUID().replace(/-/g, "")
  if (!JTI_PATTERN.test(jti)) return null
  const issuedAt = Math.floor((input.now ?? Date.now()) / 1000)
  const claims: OwnerSessionAssertionClaims = {
    version: OWNER_SESSION_ASSERTION_VERSION,
    serviceId: SERVICE_ID,
    keyId: config.keyId,
    sessionRef: input.sessionReference,
    accountId: input.accountId,
    deviceId: input.deviceId,
    scopes: [...input.scopes],
    requestNonce: input.requestNonce,
    issuedAt,
    expiresAt: issuedAt + ttlSeconds,
    jti,
  }
  try {
    const payload = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url")
    const signature = sign(null, canonicalizeOwnerSessionAssertion(claims), config.privateKey).toString("base64url")
    return { token: `${payload}.${signature}`, claims }
  } catch {
    return null
  }
}

export function parseOwnerSessionAssertion(token: string): OwnerSessionAssertionClaims | null {
  const parts = token.split(".")
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null
  try {
    const decoded: unknown = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"))
    if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) return null
    const claims = decoded as Partial<OwnerSessionAssertionClaims>
    if (claims.version !== OWNER_SESSION_ASSERTION_VERSION || claims.serviceId !== SERVICE_ID) return null
    if (typeof claims.keyId !== "string" || !KEY_ID_PATTERN.test(claims.keyId)) return null
    if (typeof claims.sessionRef !== "string" || !SESSION_REF_PATTERN.test(claims.sessionRef)) return null
    if (typeof claims.accountId !== "string" || !ACCOUNT_ID_PATTERN.test(claims.accountId)) return null
    if (typeof claims.deviceId !== "string" || !DEVICE_ID_PATTERN.test(claims.deviceId)) return null
    if (!Array.isArray(claims.scopes) || !claims.scopes.every(isOwnerSessionScope) || !validScopes(claims.scopes)) return null
    if (typeof claims.requestNonce !== "string" || !NONCE_PATTERN.test(claims.requestNonce)) return null
    if (typeof claims.issuedAt !== "number" || !Number.isSafeInteger(claims.issuedAt)) return null
    if (typeof claims.expiresAt !== "number" || !Number.isSafeInteger(claims.expiresAt)) return null
    if (claims.expiresAt <= claims.issuedAt || claims.expiresAt - claims.issuedAt > OWNER_ASSERTION_MAX_TTL_SECONDS) return null
    if (typeof claims.jti !== "string" || !JTI_PATTERN.test(claims.jti)) return null
    return claims as OwnerSessionAssertionClaims
  } catch {
    return null
  }
}

export function verifyOwnerSessionAssertion(
  token: string | undefined,
  options: {
    env?: OwnerAssertionEnvironment
    publicKeyPem?: string
    expectedKeyId?: string
    expectedNonce?: string
    requiredScope?: OwnerSessionScope
    now?: number
  } = {},
): OwnerSessionAssertionClaims | null {
  if (!token) return null
  const claims = parseOwnerSessionAssertion(token)
  if (!claims) return null
  const parts = token.split(".")
  if (parts.length !== 2 || !parts[1]) return null
  try {
    let publicKey: KeyObject
    if (options.publicKeyPem) {
      publicKey = createPublicKey(options.publicKeyPem)
    } else {
      const config = loadSigningConfiguration(options.env ?? process.env)
      if (!config) return null
      if (options.expectedKeyId && config.keyId !== options.expectedKeyId) return null
      publicKey = createPublicKey(config.privateKey)
    }
    if (publicKey.asymmetricKeyType !== "ed25519") return null
    if (options.expectedKeyId && claims.keyId !== options.expectedKeyId) return null
    const valid = verify(
      null,
      canonicalizeOwnerSessionAssertion(claims),
      publicKey,
      Buffer.from(parts[1], "base64url"),
    )
    if (!valid) return null
  } catch {
    return null
  }
  const nowSeconds = Math.floor((options.now ?? Date.now()) / 1000)
  if (claims.issuedAt > nowSeconds + CLOCK_SKEW_SECONDS) return null
  if (claims.expiresAt <= nowSeconds || claims.issuedAt < nowSeconds - OWNER_ASSERTION_MAX_TTL_SECONDS) return null
  if (options.expectedNonce && claims.requestNonce !== options.expectedNonce) return null
  if (options.requiredScope && !claims.scopes.includes(options.requiredScope)) return null
  return claims
}
