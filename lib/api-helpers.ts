import { createHash } from "node:crypto"
import { NextRequest, NextResponse } from "next/server.js"
import { getAdminSessionDetails, getAdminSessionToken } from "./admin-session.ts"
import { readOwnerFreshAuthToken, verifyOwnerFreshAuthGrant } from "./owner-fresh-auth.ts"
import type { FreshAuthPurpose } from "./owner-fresh-auth-shared.ts"
import { isTrustedRequestOrigin } from "./request-origin.ts"

export const NO_STORE_HEADERS = { "Cache-Control": "no-store" } as const

export function json(body: unknown, status = 200) {
  return NextResponse.json(body, { status, headers: NO_STORE_HEADERS })
}

export function isSameOrigin(request: NextRequest): boolean {
  return isTrustedRequestOrigin(request)
}

export type OwnerContext = { email: string; reference: string }

export type OwnerResult = { ok: true; owner: OwnerContext } | { ok: false; response: NextResponse }

export async function requireOwner(request: NextRequest): Promise<OwnerResult> {
  try {
    const details = await getAdminSessionDetails(getAdminSessionToken(request))
    if (!details) return { ok: false, response: json({ error: "Administrator authentication required." }, 401) }
    return { ok: true, owner: { email: details.email, reference: details.reference } }
  } catch {
    return { ok: false, response: json({ error: "Administrator session could not be verified." }, 503) }
  }
}

export type FreshAuthResult = { ok: true; claims: { expiresAt: number } } | { ok: false; response: NextResponse }

/**
 * Sensitive owner operations require a fresh (step-up) authorization grant
 * issued after the owner re-entered the owner password for that exact purpose.
 * The grant is bound to the verified session reference, so it cannot be reused
 * from another session or for another operation.
 */
export function requireFreshOwnerAuthorization(
  request: NextRequest,
  owner: OwnerContext,
  purpose: FreshAuthPurpose,
): FreshAuthResult {
  const granted = verifyOwnerFreshAuthGrant(readOwnerFreshAuthToken(request) ?? undefined, {
    sessionReference: owner.reference,
    purpose,
  })
  if (granted) return { ok: true, claims: { expiresAt: granted.exp } }
  return {
    ok: false,
    response: NextResponse.json(
      { error: "Fresh owner authorization required for this operation.", reauthRequired: true, purpose },
      { status: 403, headers: { ...NO_STORE_HEADERS, "X-FX1-Reauth-Required": purpose } },
    ),
  }
}

export type JsonBodyResult =
  | { ok: true; value: Record<string, unknown>; rawSha256: string }
  | { ok: false; response: NextResponse }

export async function readJsonObject(request: NextRequest, maxBytes = 8_192): Promise<JsonBodyResult> {
  let raw: string
  try {
    raw = await request.text()
  } catch {
    return { ok: false, response: json({ error: "Request body could not be read." }, 400) }
  }
  if (new TextEncoder().encode(raw).byteLength > maxBytes) {
    return { ok: false, response: json({ error: "Request body is too large." }, 413) }
  }
  try {
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error()
    const rawSha256 = createHash("sha256").update(raw, "utf8").digest("hex")
    return { ok: true, value: parsed as Record<string, unknown>, rawSha256 }
  } catch {
    return { ok: false, response: json({ error: "Request body must be a JSON object." }, 400) }
  }
}

export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
