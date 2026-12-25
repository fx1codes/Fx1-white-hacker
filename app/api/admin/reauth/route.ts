import { NextRequest } from "next/server.js"
import { isSameOrigin, json, readJsonObject, requireOwner } from "../../../../lib/api-helpers.ts"
import {
  authenticateAdmin,
  checkAdminLoginThrottle,
  clearAdminLoginThrottle,
  recordAuthEvent,
} from "../../../../lib/admin-session.ts"
import { issueOwnerFreshAuthGrant } from "../../../../lib/owner-fresh-auth.ts"
import { OWNER_FRESH_AUTH_TTL_SECONDS, isFreshAuthPurpose } from "../../../../lib/owner-fresh-auth-shared.ts"

/**
 * Fresh (step-up) owner authorization. The owner re-enters the owner password
 * on an already-verified session for one named sensitive purpose. A short-lived
 * grant bound to the session reference and purpose is returned; it is sent as
 * X-FX1-Owner-Reauth on the sensitive request. The password is never echoed,
 * logged or stored.
 */
export async function POST(request: NextRequest) {
  if (!isSameOrigin(request)) return json({ error: "Same-origin requests only." }, 403)
  const auth = await requireOwner(request)
  if (!auth.ok) return auth.response

  const body = await readJsonObject(request, 4_096)
  if (!body.ok) return body.response
  const purpose = body.value.purpose
  if (!isFreshAuthPurpose(purpose)) return json({ error: "Unsupported fresh-authorization purpose." }, 400)
  const password = typeof body.value.password === "string" ? body.value.password : ""
  if (password.length === 0 || password.length > 256) {
    await recordAuthEvent({
      email: auth.owner.email,
      action: "owner_reauth",
      outcome: "rejected",
      detail: { purpose, reason: "password_missing" },
    }).catch(() => undefined)
    return json({ error: "Owner password is required." }, 400)
  }

  let allowed: boolean
  try {
    allowed = await checkAdminLoginThrottle()
  } catch {
    return json({ error: "Owner re-authorization is temporarily unavailable." }, 503)
  }
  if (!allowed) {
    await recordAuthEvent({
      email: auth.owner.email,
      action: "owner_reauth",
      outcome: "rate_limited",
      detail: { purpose },
    }).catch(() => undefined)
    return json({ error: "Too many verification attempts. Try again in one minute." }, 429)
  }

  if (!authenticateAdmin(auth.owner.email, password)) {
    await recordAuthEvent({
      email: auth.owner.email,
      action: "owner_reauth",
      outcome: "rejected",
      detail: { purpose },
    }).catch(() => undefined)
    return json({ error: "Owner password is incorrect." }, 401)
  }

  const issued = issueOwnerFreshAuthGrant({ sessionReference: auth.owner.reference, purpose })
  if (!issued) {
    return json({ error: "Fresh owner authorization could not be issued on this deployment." }, 503)
  }
  await clearAdminLoginThrottle().catch(() => undefined)
  const expiresAt = new Date(issued.claims.exp * 1000).toISOString()
  await recordAuthEvent({
    email: auth.owner.email,
    action: "owner_reauth",
    outcome: "success",
    detail: { purpose, expiresAt },
  }).catch(() => undefined)

  return json({
    grant: issued.grant,
    purpose,
    expiresAt,
    ttlSeconds: OWNER_FRESH_AUTH_TTL_SECONDS,
  })
}
