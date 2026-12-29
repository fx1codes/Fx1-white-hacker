import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  hkdfSync,
  randomBytes,
  type KeyObject,
} from "node:crypto"

/**
 * Server-only configuration model for the WHITE HACKER -> SHADOWCORE signed
 * service channel. Every field is validated against the actual SHADOWCORE
 * contract (service key, origin, FX1 device credential) and reported as a
 * sanitized status record. Secret values never appear in reports, logs or
 * API responses.
 */

if (typeof window !== "undefined") {
  throw new Error("SHADOWCORE configuration is server-only.")
}

export const SHADOWCORE_CONFIG_STORE_ID = "primary"
const PORTAL_CONFIG_AAD = "fx1-shadowcore-portal-config-v1"
const PORTAL_CONFIG_SALT = "fx1-shadowcore-portal-config-v1"
const MIN_SESSION_SECRET_LENGTH = 32

const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/
const UUID_PATTERN = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/
const DEVICE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43,128}$/
const ACCOUNT_ID_PATTERN = /^fx1_[a-f0-9]{64}$/
const LOCAL_ENGINE_TOKEN_PATTERN = /^[A-Za-z0-9._~+/-]{16,256}$/

export const SHADOWCORE_SERVICE_PERMISSIONS = [
  "service:verify",
  "service:status:read",
  "learning:read",
  "learning:write",
  "learning:review",
  "learning:delete",
  "observations:write",
  "feedback:write",
  "devices:read",
  "devices:manage",
  "brain:query",
] as const

/**
 * Standard requestable permissions. They form the default grant request when a
 * portal configuration has never selected permissions explicitly.
 */
export const SHADOWCORE_REQUESTABLE_PERMISSIONS = [
  "brain:query",
  "learning:read",
  "learning:write",
  "learning:review",
  "observations:write",
  "feedback:write",
  "devices:read",
  "devices:manage",
] as const

/**
 * Permissions that are never requested or granted by default. Each one must be
 * enabled explicitly by the owner (fresh owner authorization required), must be
 * provisioned explicitly on the SHADOWCORE service key, and is never inherited
 * from an existing or default key.
 */
export const SHADOWCORE_EXPLICIT_ONLY_PERMISSIONS = ["learning:delete"] as const

/** Every permission the WHITE HACKER portal may request, including explicit opt-ins. */
export const SHADOWCORE_GRANTABLE_PERMISSIONS = [
  ...SHADOWCORE_REQUESTABLE_PERMISSIONS,
  ...SHADOWCORE_EXPLICIT_ONLY_PERMISSIONS,
] as const

export type ShadowcoreGrantablePermission = (typeof SHADOWCORE_GRANTABLE_PERMISSIONS)[number]

export type ShadowcorePermissionAccess = "read" | "write" | "review" | "delete" | "query" | "device"

export type ShadowcorePermissionDescriptor = {
  id: ShadowcoreGrantablePermission
  label: string
  access: ShadowcorePermissionAccess
  description: string
  explicitOnly: boolean
  irreversible: boolean
}

/** Human-readable catalog used by the portal UI to keep read, review and delete distinct. */
export const SHADOWCORE_PERMISSION_CATALOG: readonly ShadowcorePermissionDescriptor[] = [
  { id: "brain:query", label: "BRAIN reasoning query", access: "query", description: "Runs signed BRAIN reasoning queries on the owner's behalf.", explicitOnly: false, irreversible: false },
  { id: "learning:read", label: "Approved knowledge read", access: "read", description: "Reads the approved MIND learning snapshot.", explicitOnly: false, irreversible: false },
  { id: "learning:write", label: "Propose learning records", access: "write", description: "Proposes lessons and corrections for review. Cannot approve or delete.", explicitOnly: false, irreversible: false },
  { id: "learning:review", label: "Review proposed knowledge", access: "review", description: "Approves or rejects proposed learning records. Never authorizes deletion.", explicitOnly: false, irreversible: false },
  { id: "learning:delete", label: "Delete learning records", access: "delete", description: "Irreversibly deletes MIND learning records. Never granted by default and never inferred from learning:review; the owner must enable it explicitly and SHADOWCORE must provision it on the service key.", explicitOnly: true, irreversible: true },
  { id: "observations:write", label: "Propose observations", access: "write", description: "Proposes owner observations for review.", explicitOnly: false, irreversible: false },
  { id: "feedback:write", label: "Submit feedback", access: "write", description: "Submits feedback and optional corrections.", explicitOnly: false, irreversible: false },
  { id: "devices:read", label: "Read device state", access: "device", description: "Reads SHADOWCORE device and Command Centre state for the owner.", explicitOnly: false, irreversible: false },
  { id: "devices:manage", label: "Manage FX1 devices", access: "device", description: "Revokes devices enrolled in the FX1 account.", explicitOnly: false, irreversible: false },
]

export const SHADOWCORE_MANDATORY_PERMISSIONS = ["service:verify", "service:status:read"] as const

export const DEFAULT_REQUESTED_PERMISSIONS: readonly string[] = [...SHADOWCORE_REQUESTABLE_PERMISSIONS]

export const DEFAULT_ENGINE_URL = "http://127.0.0.1:8765"
export const ENGINE_TRUSTED_ORIGINS_ENV = "FX1_ENGINE_TRUSTED_ORIGINS"

export type ShadowcoreConfigField =
  | "origin"
  | "keyId"
  | "privateKey"
  | "allowInsecureLocalDev"
  | "deviceId"
  | "deviceToken"
  | "accountId"
  | "engineUrl"
  | "localEngineToken"

export type ShadowcoreConfigGroup = "connection" | "device" | "owner" | "local-engine"
export type ShadowcoreConfigSource = "environment" | "portal" | "default" | "missing"

export type ShadowcoreConfigEnvironment = {
  NODE_ENV?: string
  SHADOWCORE_ORIGIN?: string
  SHADOWCORE_SERVICE_KEY_ID?: string
  SHADOWCORE_SERVICE_PRIVATE_KEY?: string
  SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV?: string
  FX1_DEVICE_ID?: string
  FX1_DEVICE_TOKEN?: string
  FX1_ACCOUNT_ID?: string
  FX1_ENGINE_URL?: string
  FX1_ENGINE_TRUSTED_ORIGINS?: string
  FX1_LOCAL_API_TOKEN?: string
}

export type ShadowcorePortalValues = {
  origin?: string
  keyId?: string
  privateKey?: string
  allowInsecureLocalDev?: boolean
  deviceId?: string
  deviceToken?: string
  accountId?: string
  engineUrl?: string
  localEngineToken?: string
  requestedPermissions?: string[]
}

export type ShadowcoreConfigCheck = {
  field: ShadowcoreConfigField
  envName: string
  label: string
  group: ShadowcoreConfigGroup
  required: boolean
  present: boolean
  valid: boolean
  source: ShadowcoreConfigSource
  issue: string | null
  formatHint: string
  usedFor: string
  secret: boolean
}

export type ShadowcoreConfigEvaluation = {
  checks: ShadowcoreConfigCheck[]
  resolved: {
    origin: URL | null
    keyId: string | null
    privateKey: KeyObject | null
    deviceId: string | null
    deviceToken: string | null
    accountId: string | null
    allowInsecureLocalDev: boolean
    engineUrl: string
    localEngineToken: string | null
    requestedPermissions: string[]
  }
  publicKeyPem: string | null
  publicKeyFingerprint: string | null
  serviceChannel: { configured: boolean; anyPresent: boolean }
  deviceCredential: { configured: boolean; valid: boolean; anyPresent: boolean }
  missing: ShadowcoreConfigField[]
  invalid: ShadowcoreConfigField[]
}

type FieldSpec = {
  field: ShadowcoreConfigField
  envName: string
  label: string
  group: ShadowcoreConfigGroup
  required: boolean
  secret: boolean
  formatHint: string
  usedFor: string
}

export const SHADOWCORE_CONFIG_FIELDS: readonly FieldSpec[] = [
  {
    field: "origin",
    envName: "SHADOWCORE_ORIGIN",
    label: "SHADOWCORE origin",
    group: "connection",
    required: true,
    secret: false,
    formatHint: "HTTPS origin only, e.g. https://shadowcore.example.com (plain HTTP is accepted only for loopback with NODE_ENV=development and the local-dev opt-in).",
    usedFor: "Signed service requests to /api/integrations/white-hacker/v1/*.",
  },
  {
    field: "keyId",
    envName: "SHADOWCORE_SERVICE_KEY_ID",
    label: "Service key ID",
    group: "connection",
    required: true,
    secret: false,
    formatHint: "1-80 characters: letters, digits, dot, underscore or dash. Must match the key ID provisioned in SHADOWCORE.",
    usedFor: "X-FX1-Key-ID on every signed request.",
  },
  {
    field: "privateKey",
    envName: "SHADOWCORE_SERVICE_PRIVATE_KEY",
    label: "Ed25519 signing key",
    group: "connection",
    required: true,
    secret: true,
    formatHint: "Ed25519 private key in PKCS#8 PEM format (-----BEGIN PRIVATE KEY-----). Generate one locally with `pnpm shadowcore:keygen`.",
    usedFor: "X-FX1-Signature (FX1-SERVICE-REQUEST-V1) and X-FX1-Owner-Assertion.",
  },
  {
    field: "allowInsecureLocalDev",
    envName: "SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV",
    label: "Loopback HTTP opt-in",
    group: "connection",
    required: false,
    secret: false,
    formatHint: "Boolean. true only for NODE_ENV=development against a loopback SHADOWCORE listener.",
    usedFor: "Allows http://127.0.0.1 SHADOWCORE origins during local development.",
  },
  {
    field: "deviceId",
    envName: "FX1_DEVICE_ID",
    label: "FX1 device ID",
    group: "device",
    required: true,
    secret: false,
    formatHint: "UUID of the FX1 device enrolled in SHADOWCORE for this deployment.",
    usedFor: "deviceId on BRAIN queries, MIND learning calls and the owner assertion.",
  },
  {
    field: "deviceToken",
    envName: "FX1_DEVICE_TOKEN",
    label: "FX1 device token",
    group: "device",
    required: true,
    secret: true,
    formatHint: "43-128 characters of [A-Za-z0-9_-] (for example 32 random bytes in base64url).",
    usedFor: "deviceToken credential on BRAIN queries and MIND learning calls.",
  },
  {
    field: "accountId",
    envName: "FX1_ACCOUNT_ID",
    label: "FX1 account ID",
    group: "owner",
    required: false,
    secret: false,
    formatHint: "fx1_ followed by 64 lowercase hex characters. Leave unset to use the owner-email derivation.",
    usedFor: "accountId on BRAIN queries, MIND learning calls and the owner assertion.",
  },
  {
    field: "engineUrl",
    envName: "FX1_ENGINE_URL",
    label: "Local engine URL",
    group: "local-engine",
    required: false,
    secret: false,
    formatHint: "Loopback HTTP such as http://127.0.0.1:8765 (default), or an HTTPS origin explicitly listed in FX1_ENGINE_TRUSTED_ORIGINS. Arbitrary origins are rejected so the engine token is never sent to them.",
    usedFor: "Server-side health check of the optional Local Python engine; the bearer token is only sent to this pinned origin.",
  },
  {
    field: "localEngineToken",
    envName: "FX1_LOCAL_API_TOKEN",
    label: "Local engine token",
    group: "local-engine",
    required: false,
    secret: true,
    formatHint: "16-256 characters without whitespace. Must equal the token configured on the Local Python engine.",
    usedFor: "Bearer token for the Local Python engine /api/v1/health check.",
  },
]

function specFor(field: ShadowcoreConfigField): FieldSpec {
  const spec = SHADOWCORE_CONFIG_FIELDS.find((entry) => entry.field === field)
  if (!spec) throw new Error(`Unknown SHADOWCORE configuration field: ${field}`)
  return spec
}

function text(value: unknown): string {
  return typeof value === "string" ? value.trim() : ""
}

export function isLoopbackHostname(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "::1"
}

/**
 * Parses the explicit allowlist of HTTPS engine origins. Entries must be bare
 * origins (no credentials, path, query or fragment) and HTTPS, except for
 * loopback HTTP origins which are inherently local to the engine host.
 */
export function parseEngineTrustedOrigins(env: ShadowcoreConfigEnvironment = process.env): Set<string> {
  const origins = new Set<string>()
  for (const entry of text(env.FX1_ENGINE_TRUSTED_ORIGINS).split(/[,\s]+/)) {
    if (!entry) continue
    let url: URL
    try {
      url = new URL(entry)
    } catch {
      continue
    }
    if (url.username || url.password || url.pathname !== "/" || url.search || url.hash) continue
    if (url.protocol === "https:" || (url.protocol === "http:" && isLoopbackHostname(url.hostname))) {
      origins.add(url.origin)
    }
  }
  return origins
}

/**
 * True only for the local loopback engine or an HTTPS origin that the operator
 * explicitly allowlisted. This is the choke point that decides whether
 * FX1_LOCAL_API_TOKEN may be attached to an outbound engine request.
 */
export function isTrustedEngineOrigin(value: URL | string, env: ShadowcoreConfigEnvironment = process.env): boolean {
  let url: URL
  try {
    url = typeof value === "string" ? new URL(value) : value
  } catch {
    return false
  }
  if (url.username || url.password || url.pathname !== "/" || url.search || url.hash) return false
  if (url.protocol === "http:" && isLoopbackHostname(url.hostname)) return true
  if (url.protocol !== "https:") return false
  return parseEngineTrustedOrigins(env).has(url.origin)
}

function parseEngineUrl(value: string, trustedOrigins: ReadonlySet<string>): { url: URL } | { issue: string } {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return { issue: "Must be an absolute URL such as http://127.0.0.1:8765 or an allowlisted HTTPS origin." }
  }
  if (url.username || url.password) return { issue: "The engine URL must not contain credentials." }
  if (url.pathname !== "/" || url.search || url.hash) {
    return { issue: "Use the engine origin only (no path, query string or fragment)." }
  }
  if (url.protocol === "http:" && isLoopbackHostname(url.hostname)) return { url }
  if (url.protocol !== "https:") {
    return { issue: "Must be an HTTPS origin or a loopback HTTP origin (for example http://127.0.0.1:8765)." }
  }
  if (!trustedOrigins.has(url.origin)) {
    return { issue: `HTTPS engine origins must be listed in ${ENGINE_TRUSTED_ORIGINS_ENV}.` }
  }
  return { url }
}

type FieldValidation =
  | { ok: true; normalized: string | boolean }
  | { ok: false; issue: string }

function parseOrigin(value: string, allowLoopbackHttp: boolean): { url: URL } | { issue: string } {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return { issue: "Must be a valid absolute URL, for example https://shadowcore.example.com." }
  }
  if (url.username || url.password) return { issue: "The origin must not contain credentials." }
  if (url.pathname !== "/" || url.search || url.hash) {
    return { issue: "Use the origin only (no path, query string or fragment)." }
  }
  if (url.protocol === "https:") return { url }
  if (url.protocol === "http:") {
    if (allowLoopbackHttp && isLoopbackHostname(url.hostname)) return { url }
    return { issue: "Plain HTTP is accepted only for loopback development with SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV=true." }
  }
  return { issue: "Only HTTPS origins are accepted." }
}

function parseEd25519PrivateKey(value: string): { key: KeyObject } | { issue: string } {
  const normalized = value.replace(/\\n/g, "\n").trim()
  if (!normalized) return { issue: "The signing key is empty." }
  if (normalized.length > 8_192) return { issue: "The signing key is too large to be a single Ed25519 PKCS#8 PEM." }
  if (!normalized.includes("-----BEGIN PRIVATE KEY-----")) {
    return { issue: "Must be a PKCS#8 PEM private key beginning with -----BEGIN PRIVATE KEY-----." }
  }
  try {
    const key = createPrivateKey(normalized)
    if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") {
      return { issue: "The signing key must be an Ed25519 private key." }
    }
    return { key }
  } catch {
    return { issue: "The signing key could not be parsed as a PKCS#8 Ed25519 private key." }
  }
}

function validateField(
  field: ShadowcoreConfigField,
  rawValue: unknown,
  allowLoopbackHttp: boolean,
  engineTrustedOrigins: ReadonlySet<string>,
): FieldValidation {
  switch (field) {
    case "origin": {
      const value = text(rawValue)
      if (!value) return { ok: false, issue: "Missing." }
      const parsed = parseOrigin(value, allowLoopbackHttp)
      return "issue" in parsed ? { ok: false, issue: parsed.issue } : { ok: true, normalized: value }
    }
    case "keyId": {
      const value = text(rawValue)
      if (!value) return { ok: false, issue: "Missing." }
      return KEY_ID_PATTERN.test(value)
        ? { ok: true, normalized: value }
        : { ok: false, issue: "Must match the SHADOWCORE key ID pattern: 1-80 characters of [A-Za-z0-9._-], starting with a letter or digit." }
    }
    case "privateKey": {
      const value = typeof rawValue === "string" ? rawValue : ""
      if (!value.trim()) return { ok: false, issue: "Missing." }
      const parsed = parseEd25519PrivateKey(value)
      return "issue" in parsed ? { ok: false, issue: parsed.issue } : { ok: true, normalized: value.replace(/\\n/g, "\n").trim() }
    }
    case "allowInsecureLocalDev": {
      if (rawValue === undefined || rawValue === null || rawValue === "") return { ok: true, normalized: false }
      if (typeof rawValue === "boolean") return { ok: true, normalized: rawValue }
      const value = text(rawValue).toLowerCase()
      if (value === "true") return { ok: true, normalized: true }
      if (value === "false") return { ok: true, normalized: false }
      return { ok: false, issue: "Must be true or false." }
    }
    case "deviceId": {
      const value = text(rawValue)
      if (!value) return { ok: false, issue: "Missing." }
      return UUID_PATTERN.test(value)
        ? { ok: true, normalized: value }
        : { ok: false, issue: "Must be a UUID; SHADOWCORE rejects non-UUID device identifiers with HTTP 401." }
    }
    case "deviceToken": {
      const value = text(rawValue)
      if (!value) return { ok: false, issue: "Missing." }
      return DEVICE_TOKEN_PATTERN.test(value)
        ? { ok: true, normalized: value }
        : { ok: false, issue: "Must be 43-128 characters of [A-Za-z0-9_-]; SHADOWCORE rejects any other device token format." }
    }
    case "accountId": {
      const value = text(rawValue)
      if (!value) return { ok: true, normalized: "" }
      return ACCOUNT_ID_PATTERN.test(value)
        ? { ok: true, normalized: value }
        : { ok: false, issue: "Must be fx1_ followed by 64 lowercase hex characters." }
    }
    case "engineUrl": {
      const value = text(rawValue)
      if (!value) return { ok: true, normalized: "" }
      const parsed = parseEngineUrl(value, engineTrustedOrigins)
      return "issue" in parsed ? { ok: false, issue: parsed.issue } : { ok: true, normalized: value }
    }
    case "localEngineToken": {
      const value = text(rawValue)
      if (!value) return { ok: true, normalized: "" }
      if (value.toLowerCase().startsWith("replace-with-") || !LOCAL_ENGINE_TOKEN_PATTERN.test(value)) {
        return { ok: false, issue: "Must be 16-256 characters of [A-Za-z0-9._~+/-] and must not be an example placeholder." }
      }
      return { ok: true, normalized: value }
    }
  }
}

/** Validates a single value for the configuration workflow form. */
export function validateShadowcoreConfigField(
  field: ShadowcoreConfigField,
  value: unknown,
  env: ShadowcoreConfigEnvironment = process.env,
): { ok: true } | { ok: false; issue: string } {
  const allowLoopbackHttp = text(env.SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV).toLowerCase() === "true"
  const result = validateField(field, value, allowLoopbackHttp, parseEngineTrustedOrigins(env))
  return result.ok ? { ok: true } : { ok: false, issue: result.issue }
}

function envValue(env: ShadowcoreConfigEnvironment, field: ShadowcoreConfigField): string | undefined {
  const spec = specFor(field)
  const raw = env[spec.envName as keyof ShadowcoreConfigEnvironment]
  return typeof raw === "string" ? raw : undefined
}

function portalValue(portal: ShadowcorePortalValues, field: ShadowcoreConfigField): string | boolean | undefined {
  switch (field) {
    case "origin": return portal.origin
    case "keyId": return portal.keyId
    case "privateKey": return portal.privateKey
    case "allowInsecureLocalDev": return portal.allowInsecureLocalDev
    case "deviceId": return portal.deviceId
    case "deviceToken": return portal.deviceToken
    case "accountId": return portal.accountId
    case "engineUrl": return portal.engineUrl
    case "localEngineToken": return portal.localEngineToken
  }
}

function normalizeRequestedPermissions(value: unknown): string[] {
  if (!Array.isArray(value)) return [...DEFAULT_REQUESTED_PERMISSIONS]
  const allowed = new Set<string>(SHADOWCORE_GRANTABLE_PERMISSIONS)
  const selected = value.filter((entry): entry is string => typeof entry === "string" && allowed.has(entry))
  return [...new Set(selected)]
}

export function isShadowcoreExplicitOnlyPermission(permission: string): boolean {
  return (SHADOWCORE_EXPLICIT_ONLY_PERMISSIONS as readonly string[]).includes(permission)
}

export function hasShadowcoreLearningDeletePermission(permissions: readonly string[]): boolean {
  return permissions.includes("learning:delete")
}

export type LearningDeleteGrantChange = "granted" | "revoked" | null

/**
 * Compares two requested-permission lists and reports whether the owner
 * explicitly granted or revoked the irreversible `learning:delete` permission.
 * Because explicit-only permissions are absent from DEFAULT_REQUESTED_PERMISSIONS,
 * nothing is reported as granted unless the owner listed it themselves.
 */
export function describeLearningDeleteGrantChange(
  previous: readonly string[],
  next: readonly string[],
): LearningDeleteGrantChange {
  const before = hasShadowcoreLearningDeletePermission(previous)
  const after = hasShadowcoreLearningDeletePermission(next)
  if (!before && after) return "granted"
  if (before && !after) return "revoked"
  return null
}

/**
 * Evaluates environment variables (authoritative) merged with portal-saved
 * values (fill only fields the environment leaves empty). Pure and synchronous.
 */
export function evaluateShadowcoreConfig(
  env: ShadowcoreConfigEnvironment = process.env,
  portal: ShadowcorePortalValues = {},
): ShadowcoreConfigEvaluation {
  const allowFlagEnv = text(env.SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV)
  const allowInsecureLocalDev = allowFlagEnv
    ? allowFlagEnv.toLowerCase() === "true"
    : portal.allowInsecureLocalDev === true
  // Loopback HTTP is valid only for development; NODE_ENV is always environment-controlled.
  const allowLoopbackHttp = allowInsecureLocalDev && env.NODE_ENV === "development"
  const engineTrustedOrigins = parseEngineTrustedOrigins(env)

  const checks: ShadowcoreConfigCheck[] = SHADOWCORE_CONFIG_FIELDS.map((spec) => {
    const envRaw = envValue(env, spec.field)
    const portalRaw = portalValue(portal, spec.field)
    const envPresent = typeof envRaw === "string" && envRaw.trim().length > 0
    const portalPresent = typeof portalRaw === "boolean" ? portalRaw : typeof portalRaw === "string" && portalRaw.trim().length > 0
    const source: ShadowcoreConfigSource = envPresent ? "environment" : portalPresent ? "portal" : "missing"
    const raw = envPresent ? envRaw : portalPresent ? portalRaw : undefined
    if (spec.field === "allowInsecureLocalDev" && !envPresent && !portalPresent) {
      return {
        field: spec.field,
        envName: spec.envName,
        label: spec.label,
        group: spec.group,
        required: spec.required,
        present: false,
        valid: true,
        source: "default",
        issue: null,
        formatHint: spec.formatHint,
        usedFor: spec.usedFor,
        secret: spec.secret,
      }
    }
    if (raw === undefined) {
      return {
        field: spec.field,
        envName: spec.envName,
        label: spec.label,
        group: spec.group,
        required: spec.required,
        present: false,
        valid: !spec.required,
        source: "missing",
        issue: spec.required ? "Missing." : null,
        formatHint: spec.formatHint,
        usedFor: spec.usedFor,
        secret: spec.secret,
      }
    }
    const result = validateField(spec.field, raw, allowLoopbackHttp, engineTrustedOrigins)
    return {
      field: spec.field,
      envName: spec.envName,
      label: spec.label,
      group: spec.group,
      required: spec.required,
      present: true,
      valid: result.ok,
      source,
      issue: result.ok ? null : result.issue,
      formatHint: spec.formatHint,
      usedFor: spec.usedFor,
      secret: spec.secret,
    }
  })

  const byField = new Map(checks.map((check) => [check.field, check]))
  const valueFor = (field: ShadowcoreConfigField): string => {
    const check = byField.get(field)
    if (!check || !check.present || check.source === "missing") return ""
    const envRaw = envValue(env, field)
    const portalRaw = portalValue(portal, field)
    const raw = check.source === "environment" ? envRaw : portalRaw
    return typeof raw === "string" ? raw.trim() : ""
  }

  const originCheck = byField.get("origin")
  let origin: URL | null = null
  if (originCheck?.valid) {
    const parsed = parseOrigin(valueFor("origin"), allowLoopbackHttp)
    if ("url" in parsed) origin = parsed.url
  }
  const keyId = byField.get("keyId")?.valid ? valueFor("keyId") : null
  let privateKey: KeyObject | null = null
  if (byField.get("privateKey")?.valid) {
    const parsed = parseEd25519PrivateKey(valueFor("privateKey"))
    if (!("issue" in parsed)) privateKey = parsed.key
  }
  const deviceId = byField.get("deviceId")?.valid ? valueFor("deviceId") : null
  const deviceToken = byField.get("deviceToken")?.valid ? valueFor("deviceToken") : null
  const accountId = byField.get("accountId")?.valid && valueFor("accountId") ? valueFor("accountId") : null
  const engineUrl = byField.get("engineUrl")?.valid && valueFor("engineUrl") ? valueFor("engineUrl") : DEFAULT_ENGINE_URL
  const localEngineToken = byField.get("localEngineToken")?.valid && valueFor("localEngineToken") ? valueFor("localEngineToken") : null

  let publicKeyPem: string | null = null
  let publicKeyFingerprint: string | null = null
  if (privateKey) {
    try {
      const publicKey = createPublicKey(privateKey)
      const der = publicKey.export({ type: "spki", format: "der" })
      publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString().trim()
      publicKeyFingerprint = `sha256:${createHash("sha256").update(der).digest("hex")}`
    } catch {
      publicKeyPem = null
      publicKeyFingerprint = null
    }
  }

  const connectionFields: ShadowcoreConfigField[] = ["origin", "keyId", "privateKey"]
  const anyServicePresent = connectionFields.some((field) => {
    const check = byField.get(field)
    return Boolean(check?.present)
  })
  const serviceConfigured = Boolean(origin && keyId && privateKey)

  const deviceAnyPresent = Boolean(byField.get("deviceId")?.present || byField.get("deviceToken")?.present)
  const deviceConfigured = Boolean(deviceId && deviceToken)

  const missing = checks.filter((check) => check.required && !check.present).map((check) => check.field)
  const invalid = checks.filter((check) => check.present && !check.valid).map((check) => check.field)

  return {
    checks,
    resolved: {
      origin,
      keyId,
      privateKey,
      deviceId,
      deviceToken,
      accountId,
      allowInsecureLocalDev,
      engineUrl,
      localEngineToken,
      requestedPermissions: normalizeRequestedPermissions(portal.requestedPermissions),
    },
    publicKeyPem,
    publicKeyFingerprint,
    serviceChannel: { configured: serviceConfigured, anyPresent: anyServicePresent },
    deviceCredential: { configured: deviceConfigured, valid: deviceConfigured, anyPresent: deviceAnyPresent },
    missing,
    invalid,
  }
}

const PORTAL_STRING_FIELDS = [
  "origin",
  "keyId",
  "privateKey",
  "deviceId",
  "deviceToken",
  "accountId",
  "engineUrl",
  "localEngineToken",
] as const

const PORTAL_FIELD_LIMITS: Record<(typeof PORTAL_STRING_FIELDS)[number], number> = {
  origin: 512,
  keyId: 80,
  privateKey: 8_192,
  deviceId: 128,
  deviceToken: 256,
  accountId: 128,
  engineUrl: 512,
  localEngineToken: 512,
}

/**
 * Allowlists and bounds the writable portal configuration fields. Unknown
 * fields are dropped and strings are trimmed; values are never echoed back.
 */
export function pickPortalShadowcoreValues(input: unknown): ShadowcorePortalValues {
  if (typeof input !== "object" || input === null || Array.isArray(input)) return {}
  const source = input as Record<string, unknown>
  const result: ShadowcorePortalValues = {}
  for (const field of PORTAL_STRING_FIELDS) {
    const raw = source[field]
    if (typeof raw !== "string") continue
    const value = raw.trim()
    if (!value || value.length > PORTAL_FIELD_LIMITS[field]) continue
    result[field] = value
  }
  if (typeof source.allowInsecureLocalDev === "boolean") {
    result.allowInsecureLocalDev = source.allowInsecureLocalDev
  }
  if (Array.isArray(source.requestedPermissions)) {
    result.requestedPermissions = normalizeRequestedPermissions(source.requestedPermissions)
  }
  return result
}

/** Envelope encryption for portal-saved credentials (AES-256-GCM, HKDF from FX1_SESSION_SECRET). */
export function derivePortalConfigKey(sessionSecret: string | undefined): Buffer | null {
  if (typeof sessionSecret !== "string" || sessionSecret.length < MIN_SESSION_SECRET_LENGTH) return null
  return Buffer.from(
    hkdfSync(
      "sha256",
      Buffer.from(sessionSecret, "utf8"),
      Buffer.from(PORTAL_CONFIG_SALT, "utf8"),
      Buffer.from("aes-256-gcm-key", "utf8"),
      32,
    ),
  )
}

export type EncryptedPortalConfig = { ciphertext: string; iv: string; tag: string }

export function encryptPortalShadowcoreValues(
  values: ShadowcorePortalValues,
  sessionSecret: string | undefined,
): EncryptedPortalConfig | null {
  const key = derivePortalConfigKey(sessionSecret)
  if (!key) return null
  try {
    const iv = randomBytes(12)
    const cipher = createCipheriv("aes-256-gcm", key, iv)
    cipher.setAAD(Buffer.from(PORTAL_CONFIG_AAD, "utf8"))
    const plaintext = Buffer.from(JSON.stringify(values), "utf8")
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
    return {
      ciphertext: ciphertext.toString("base64"),
      iv: iv.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
    }
  } catch {
    return null
  }
}

export function decryptPortalShadowcoreValues(
  record: EncryptedPortalConfig,
  sessionSecret: string | undefined,
): ShadowcorePortalValues | null {
  const key = derivePortalConfigKey(sessionSecret)
  if (!key) return null
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(record.iv, "base64"))
    decipher.setAAD(Buffer.from(PORTAL_CONFIG_AAD, "utf8"))
    decipher.setAuthTag(Buffer.from(record.tag, "base64"))
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(record.ciphertext, "base64")),
      decipher.final(),
    ]).toString("utf8")
    const parsed: unknown = JSON.parse(plaintext)
    return pickPortalShadowcoreValues(parsed)
  } catch {
    return null
  }
}

export const SHADOWCORE_ACTIVATION_STEPS: readonly { title: string; detail: string }[] = [
  {
    title: "1. Generate the WHITE HACKER signing key",
    detail: "Run `pnpm shadowcore:keygen` locally. Install the printed SHADOWCORE_SERVICE_PRIVATE_KEY on the WHITE HACKER server only (Vercel env vars or the encrypted portal store). Never send it through chat, source control or browser bundles.",
  },
  {
    title: "2. Provision the matching public key in SHADOWCORE",
    detail: "As a SHADOWCORE administrator, send the printed Ed25519 public key to SHADOWCORE's key provisioning route POST /api/settings/service-integrations/white-hacker/keys with the same keyId and a future expiresAt (maximum 365 days). SHADOWCORE grants the service permissions when the key is created. The irreversible learning:delete permission is never part of the default grant: only an FX1 account owner may add it by provisioning an account-scoped key whose explicit permissions array includes learning:delete (SHADOWCORE PR #15).",
  },
  {
    title: "3. Set the SHADOWCORE origin and key ID",
    detail: "Set SHADOWCORE_ORIGIN to the HTTPS origin of the SHADOWCORE deployment (for local loopback only: NODE_ENV=development plus SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV=true). Set SHADOWCORE_SERVICE_KEY_ID to the provisioned keyId.",
  },
  {
    title: "4. enroll this deployment as an FX1 device",
    detail: "An FX1 account owner must enroll the FX1 device inside SHADOWCORE and give WHITE HACKER its UUID and device token (FX1_DEVICE_ID, FX1_DEVICE_TOKEN) plus the FX1 account ID (FX1_ACCOUNT_ID). Service-side enrollment is denied by SHADOWCORE (HTTP 403), so this cannot be automated from WHITE HACKER.",
  },
  {
    title: "5. Run the connection probe",
    detail: "Use Run probe. HEART service validation, service status and MIND learning storage must each verify; BRAIN readiness is reported from SHADOWCORE's /capabilities declaration and requires the FX1 device credential.",
  },
]
