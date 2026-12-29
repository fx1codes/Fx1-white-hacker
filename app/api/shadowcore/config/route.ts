import { NextRequest, NextResponse } from "next/server.js"
import { json, readJsonObject, requireFreshOwnerAuthorization, requireOwner, isSameOrigin } from "../../../../lib/api-helpers.ts"
import { describeOwnerIdentityMapping } from "../../../../lib/fx1-account.ts"
import {
  DEFAULT_REQUESTED_PERMISSIONS,
  SHADOWCORE_ACTIVATION_STEPS,
  SHADOWCORE_CONFIG_FIELDS,
  SHADOWCORE_EXPLICIT_ONLY_PERMISSIONS,
  SHADOWCORE_PERMISSION_CATALOG,
  SHADOWCORE_REQUESTABLE_PERMISSIONS,
  SHADOWCORE_MANDATORY_PERMISSIONS,
  describeLearningDeleteGrantChange,
  evaluateShadowcoreConfig,
  hasShadowcoreLearningDeletePermission,
  pickPortalShadowcoreValues,
  type ShadowcoreConfigEnvironment,
  type ShadowcorePortalValues,
} from "../../../../lib/shadowcore-config.ts"
import {
  deletePortalShadowcoreConfig,
  readPortalShadowcoreConfig,
  writePortalShadowcoreConfig,
} from "../../../../lib/shadowcore-config-store.ts"
import { recordAuditEvent } from "../../../../lib/workstation-store.ts"
import { buildShadowcoreActivationChecklist } from "../../../../lib/shadowcore-activation.ts"

const noStore = { "Cache-Control": "no-store" }
const MAX_CONFIG_BODY_BYTES = 24_576
const STRING_FIELDS = ["origin", "keyId", "privateKey", "deviceId", "deviceToken", "accountId", "engineUrl", "localEngineToken"] as const
type StringField = (typeof STRING_FIELDS)[number]
const ENGINE_CONFIG_FIELDS = ["engineUrl", "localEngineToken"] as const
const ENGINE_FRESH_AUTH_PURPOSE = "engine:config_write" as const
const LEARNING_DELETE_PERMISSION = "learning:delete" as const
const DELETE_PERMISSION_FRESH_AUTH_PURPOSE = "shadowcore:delete_permission" as const

type PortalSnapshot = Awaited<ReturnType<typeof readPortalShadowcoreConfig>>

/** Stored requested permissions, falling back to the default grant request (which never includes learning:delete). */
function storedRequestedPermissions(portal: PortalSnapshot): string[] {
  return portal.values?.requestedPermissions ?? [...DEFAULT_REQUESTED_PERMISSIONS]
}

/** Whether the portal currently requests the irreversible learning:delete permission. */
function storedLearningDeletePermission(portal: PortalSnapshot): boolean {
  return hasShadowcoreLearningDeletePermission(storedRequestedPermissions(portal))
}

function storedEngineConfigFields(portal: PortalSnapshot): string[] {
  return ENGINE_CONFIG_FIELDS.filter((field) => {
    const value = portal.values?.[field]
    return typeof value === "string" && value.trim().length > 0
  })
}

function buildReport(env: ShadowcoreConfigEnvironment, portal: PortalSnapshot) {
  const evaluation = evaluateShadowcoreConfig(env, portal.values ?? {})
  return {
    checks: evaluation.checks,
    missing: evaluation.missing,
    invalid: evaluation.invalid,
    serviceChannel: evaluation.serviceChannel,
    deviceCredential: evaluation.deviceCredential,
    publicKeyPem: evaluation.publicKeyPem,
    publicKeyFingerprint: evaluation.publicKeyFingerprint,
    requestedPermissions: evaluation.resolved.requestedPermissions,
    requestablePermissions: [...SHADOWCORE_REQUESTABLE_PERMISSIONS],
    explicitOnlyPermissions: [...SHADOWCORE_EXPLICIT_ONLY_PERMISSIONS],
    permissionCatalog: [...SHADOWCORE_PERMISSION_CATALOG],
    mandatoryPermissions: [...SHADOWCORE_MANDATORY_PERMISSIONS],
    ownerIdentity: describeOwnerIdentityMapping(),
    activationSteps: [...SHADOWCORE_ACTIVATION_STEPS],
    activationChecklist: buildShadowcoreActivationChecklist({
      checks: evaluation.checks,
      publicKeyFingerprint: evaluation.publicKeyFingerprint,
      deviceCredential: evaluation.deviceCredential,
      diagnostics: null,
      revocations: null,
    }),
    portalStore: {
      available: portal.available,
      configured: portal.configured,
      reason: portal.reason,
      updatedAt: portal.updatedAt,
      updatedBy: portal.updatedBy,
    },
  }
}

async function recordConfigAudit(actor: string, action: string, outcome: string, detail: Record<string, unknown>) {
  try {
    await recordAuditEvent({ actor, category: "shadowcore", action, target: "configuration", outcome, detail })
  } catch {
    // The configuration change already succeeded; audit persistence is best-effort here.
  }
}

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const portal = await readPortalShadowcoreConfig()
  return NextResponse.json(buildReport(process.env, portal), { headers: noStore })
}

export async function POST(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const owner = auth.owner

  const parsed = await readJsonObject(request, MAX_CONFIG_BODY_BYTES)
  if (!parsed.ok) return parsed.response
  const body = parsed.value

  async function refuseWithoutEngineFreshAuth(fields: string[]): Promise<NextResponse | null> {
    const fresh = requireFreshOwnerAuthorization(request, owner, ENGINE_FRESH_AUTH_PURPOSE)
    if (fresh.ok) return null
    // The refused change is audited without recording the sensitive values themselves.
    await recordConfigAudit(owner.email, "engine_configuration_change_refused", "fresh_auth_required", { fields })
    return fresh.response
  }

  async function refuseWithoutDeletePermissionFreshAuth(change: "granted" | "revoked", scope: string): Promise<NextResponse | null> {
    const fresh = requireFreshOwnerAuthorization(request, owner, DELETE_PERMISSION_FRESH_AUTH_PURPOSE)
    if (fresh.ok) return null
    await recordConfigAudit(
      owner.email,
      change === "granted"
        ? "learning_delete_permission_grant_refused"
        : "learning_delete_permission_revocation_refused",
      "fresh_auth_required",
      { permission: LEARNING_DELETE_PERMISSION, change, scope },
    )
    return fresh.response
  }

  const existing = await readPortalShadowcoreConfig()

  if (body.clear === true) {
    const storedEngineFields = storedEngineConfigFields(existing)
    if (storedEngineFields.length > 0) {
      const refused = await refuseWithoutEngineFreshAuth(storedEngineFields)
      if (refused) return refused
    }
    const revokesDeletePermission = storedLearningDeletePermission(existing)
    if (revokesDeletePermission) {
      const refused = await refuseWithoutDeletePermissionFreshAuth("revoked", "portal_clear")
      if (refused) return refused
    }
    const cleared = await deletePortalShadowcoreConfig()
    if (!cleared.ok) {
      return json({ error: "The portal configuration store is unavailable.", reason: cleared.reason }, 503)
    }
    await recordConfigAudit(auth.owner.email, "configuration_cleared", "success", { scope: "portal" })
    if (revokesDeletePermission) {
      await recordConfigAudit(auth.owner.email, "learning_delete_permission_revoked", "success", {
        permission: LEARNING_DELETE_PERMISSION,
        change: "revoked",
        scope: "portal_clear",
      })
    }
    return NextResponse.json(buildReport(process.env, await readPortalShadowcoreConfig()), { headers: noStore })
  }

  if (!existing.available) {
    return json({
      error: existing.reason === "session_secret_missing"
        ? "FX1_SESSION_SECRET is not configured, so portal-saved credentials cannot be encrypted."
        : "The portal configuration store is unavailable.",
      reason: existing.reason,
    }, 503)
  }

  // Reject malformed field types up front; unknown keys are ignored by the allowlist.
  const candidate: ShadowcorePortalValues = { ...(existing.values ?? {}) }
  const changedFields: string[] = []
  const engineChangedFields: string[] = []
  for (const field of STRING_FIELDS) {
    const raw = body[field]
    if (raw === undefined) continue
    if (typeof raw !== "string") return json({ error: `Field ${field} must be a string.` }, 400)
    const value = raw.trim()
    if (!value) continue // empty secret input means "keep the stored value"
    candidate[field as StringField] = value
    changedFields.push(field)
    if ((ENGINE_CONFIG_FIELDS as readonly string[]).includes(field)) engineChangedFields.push(field)
  }
  if (body.allowInsecureLocalDev !== undefined) {
    if (typeof body.allowInsecureLocalDev !== "boolean") {
      return json({ error: "Field allowInsecureLocalDev must be a boolean." }, 400)
    }
    candidate.allowInsecureLocalDev = body.allowInsecureLocalDev
    changedFields.push("allowInsecureLocalDev")
  }
  if (body.requestedPermissions !== undefined) {
    const permissions = pickPortalShadowcoreValues({ requestedPermissions: body.requestedPermissions }).requestedPermissions
    if (!Array.isArray(body.requestedPermissions)) {
      return json({ error: "Field requestedPermissions must be an array of permission names." }, 400)
    }
    candidate.requestedPermissions = permissions ?? []
    changedFields.push("requestedPermissions")
  }
  if (body.clearFields !== undefined) {
    if (!Array.isArray(body.clearFields) || !body.clearFields.every((item) => typeof item === "string")) {
      return json({ error: "Field clearFields must be an array of field names." }, 400)
    }
    for (const field of body.clearFields) {
      if (!(STRING_FIELDS as readonly string[]).includes(field)) continue
      delete candidate[field as StringField]
      changedFields.push(`clear:${field}`)
      if ((ENGINE_CONFIG_FIELDS as readonly string[]).includes(field)) engineChangedFields.push(`clear:${field}`)
    }
  }

  // The engine URL decides where FX1_LOCAL_API_TOKEN is sent, and the engine token is a
  // bearer secret: changing either requires a fresh owner re-authorization grant.
  if (engineChangedFields.length > 0) {
    const refused = await refuseWithoutEngineFreshAuth(engineChangedFields)
    if (refused) return refused
  }

  // learning:delete is an explicit-only permission: enabling or removing it from
  // the requested grant needs its own fresh owner authorization and is audited.
  const deleteGrantChange = describeLearningDeleteGrantChange(
    storedRequestedPermissions(existing),
    candidate.requestedPermissions ?? [...DEFAULT_REQUESTED_PERMISSIONS],
  )
  if (deleteGrantChange) {
    const refused = await refuseWithoutDeletePermissionFreshAuth(deleteGrantChange, "portal")
    if (refused) return refused
  }

  // Validate the portal candidate in isolation (environment values are authoritative and not re-saved).
  const isolatedEnv: ShadowcoreConfigEnvironment = {
    NODE_ENV: process.env.NODE_ENV,
    FX1_ENGINE_TRUSTED_ORIGINS: process.env.FX1_ENGINE_TRUSTED_ORIGINS,
  }
  const isolated = evaluateShadowcoreConfig(isolatedEnv, candidate)
  if (isolated.invalid.length > 0) {
    return json({
      error: "The SHADOWCORE configuration is invalid.",
      fields: isolated.checks
        .filter((check) => check.present && !check.valid)
        .map((check) => ({ field: check.field, envName: check.envName, issue: check.issue })),
    }, 400)
  }

  const saved = await writePortalShadowcoreConfig(candidate, auth.owner.email)
  if (!saved.ok) {
    return json({
      error: saved.reason === "session_secret_missing"
        ? "FX1_SESSION_SECRET is not configured, so portal-saved credentials cannot be encrypted."
        : "The portal configuration store is unavailable.",
      reason: saved.reason,
    }, 503)
  }

  await recordConfigAudit(auth.owner.email, "configuration_saved", "success", {
    fields: changedFields,
    envNames: changedFields
      .filter((field) => !field.startsWith("clear:") && field !== "requestedPermissions")
      .map((field) => SHADOWCORE_CONFIG_FIELDS.find((spec) => spec.field === field)?.envName)
      .filter(Boolean),
  })
  if (deleteGrantChange) {
    await recordConfigAudit(
      auth.owner.email,
      deleteGrantChange === "granted" ? "learning_delete_permission_granted" : "learning_delete_permission_revoked",
      "success",
      {
        permission: LEARNING_DELETE_PERMISSION,
        change: deleteGrantChange,
        scope: "requested_permissions",
        source: "portal",
        note: deleteGrantChange === "granted"
          ? "The owner explicitly requested learning:delete. SHADOWCORE only grants it when the service key is provisioned with this permission."
          : "learning:delete is no longer requested by this deployment.",
      },
    )
  }

  return NextResponse.json(buildReport(process.env, await readPortalShadowcoreConfig()), { headers: noStore })
}

export async function DELETE(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response
  const existing = await readPortalShadowcoreConfig()
  const storedEngineFields = storedEngineConfigFields(existing)
  if (storedEngineFields.length > 0) {
    const fresh = requireFreshOwnerAuthorization(request, auth.owner, ENGINE_FRESH_AUTH_PURPOSE)
    if (!fresh.ok) {
      await recordConfigAudit(auth.owner.email, "engine_configuration_change_refused", "fresh_auth_required", { fields: storedEngineFields })
      return fresh.response
    }
  }
  const revokesDeletePermission = storedLearningDeletePermission(existing)
  if (revokesDeletePermission) {
    const fresh = requireFreshOwnerAuthorization(request, auth.owner, DELETE_PERMISSION_FRESH_AUTH_PURPOSE)
    if (!fresh.ok) {
      await recordConfigAudit(auth.owner.email, "learning_delete_permission_revocation_refused", "fresh_auth_required", {
        permission: LEARNING_DELETE_PERMISSION,
        change: "revoked",
        scope: "portal_clear",
      })
      return fresh.response
    }
  }
  const cleared = await deletePortalShadowcoreConfig()
  if (!cleared.ok) {
    return json({ error: "The portal configuration store is unavailable.", reason: cleared.reason }, 503)
  }
  await recordConfigAudit(auth.owner.email, "configuration_cleared", "success", { scope: "portal" })
  if (revokesDeletePermission) {
    await recordConfigAudit(auth.owner.email, "learning_delete_permission_revoked", "success", {
      permission: LEARNING_DELETE_PERMISSION,
      change: "revoked",
      scope: "portal_clear",
    })
  }
  return NextResponse.json(buildReport(process.env, await readPortalShadowcoreConfig()), { headers: noStore })
}
