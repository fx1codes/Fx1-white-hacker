import { NextRequest, NextResponse } from "next/server.js"
import { isAdminRequestAuthenticated } from "../../../../lib/admin-session.ts"
import { isTrustedRequestOrigin } from "../../../../lib/request-origin.ts"
import {
  DEFAULT_ENGINE_URL,
  evaluateShadowcoreConfig,
  isLoopbackHostname,
  isTrustedEngineOrigin,
} from "../../../../lib/shadowcore-config.ts"
import { readPortalShadowcoreConfig } from "../../../../lib/shadowcore-config-store.ts"

const noStore = { "Cache-Control": "no-store" }

function isSameOrigin(request: NextRequest): boolean {
  return isTrustedRequestOrigin(request)
}

type EngineTarget =
  | { ok: true; healthUrl: URL; origin: string; runtime: "local" | "external" }
  | { ok: false; code: EngineDiagnosisCode; detail: string }

type EngineDiagnosisCode =
  | "engine_url_invalid"
  | "engine_token_missing"
  | "engine_token_invalid"
  | "external_runtime_required"
  | "engine_unreachable"
  | "engine_auth_rejected"

function diagnoseTarget(
  engineUrl: string,
  engineUrlInvalid: string | null,
  token: string | null,
  tokenInvalid: string | null,
  deployed: boolean,
): EngineTarget {
  if (engineUrlInvalid) return { ok: false, code: "engine_url_invalid", detail: engineUrlInvalid }
  if (tokenInvalid) return { ok: false, code: "engine_token_invalid", detail: tokenInvalid }

  let origin: URL
  try {
    origin = new URL(engineUrl || DEFAULT_ENGINE_URL)
  } catch {
    return { ok: false, code: "engine_url_invalid", detail: "The configured engine URL is not a valid absolute URL." }
  }
  if (!isTrustedEngineOrigin(origin)) {
    return {
      ok: false,
      code: "engine_url_invalid",
      detail: "The engine origin is not a loopback host or an HTTPS origin listed in FX1_ENGINE_TRUSTED_ORIGINS. The engine token was not sent.",
    }
  }
  const local = isLoopbackHostname(origin.hostname)
  if (local && deployed) {
    return {
      ok: false,
      code: "external_runtime_required",
      detail: "The Local Python engine binds to loopback and cannot run inside the Vercel runtime. Run it on a persistent host and point FX1_ENGINE_URL at that HTTPS origin.",
    }
  }
  if (!token) {
    return {
      ok: false,
      code: "engine_token_missing",
      detail: "The local engine token is not configured in the server environment.",
    }
  }
  return {
    ok: true,
    healthUrl: new URL("/api/v1/health", origin),
    origin: origin.origin,
    runtime: local ? "local" : "external",
  }
}

export async function GET(request: NextRequest) {
  if (!isSameOrigin(request)) {
    return NextResponse.json(
      { detail: "Same-origin requests only." },
      { status: 403, headers: noStore },
    )
  }

  if (!(await isAdminRequestAuthenticated(request))) {
    return NextResponse.json(
      { error: "Administrator authentication required." },
      { status: 401, headers: noStore },
    )
  }

  const portal = await readPortalShadowcoreConfig()
  const evaluation = evaluateShadowcoreConfig(process.env, portal.values ?? {})
  const check = (field: "engineUrl" | "localEngineToken") => evaluation.checks.find((entry) => entry.field === field)
  const engineUrlCheck = check("engineUrl")
  const tokenCheck = check("localEngineToken")
  const target = diagnoseTarget(
    evaluation.resolved.engineUrl,
    engineUrlCheck?.present && !engineUrlCheck.valid ? engineUrlCheck.issue : null,
    evaluation.resolved.localEngineToken,
    tokenCheck?.present && !tokenCheck.valid ? tokenCheck.issue : null,
    Boolean(process.env.VERCEL || process.env.VERCEL_ENV),
  )
  if (!target.ok) {
    return NextResponse.json(
      { code: target.code, detail: target.detail },
      { status: 503, headers: noStore },
    )
  }

  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const response = await fetch(target.healthUrl, {
        headers: { Authorization: `Bearer ${evaluation.resolved.localEngineToken}` },
        cache: "no-store",
        redirect: "error",
        signal: AbortSignal.timeout(2_500),
      })
      if (response.status === 401 || response.status === 403) {
        return NextResponse.json(
          {
            code: "engine_auth_rejected",
            detail: "The Local Python engine rejected the configured token. Confirm FX1_LOCAL_API_TOKEN matches the engine configuration.",
          },
          { status: 502, headers: noStore },
        )
      }
      if (response.status >= 500 && attempt === 0) {
        await new Promise((resolve) => setTimeout(resolve, 250))
        continue
      }

      const body = await response.arrayBuffer()
      return new NextResponse(body, {
        status: response.status,
        headers: {
          "Content-Type": response.headers.get("content-type") ?? "application/json",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "X-FX1-Engine-Runtime": target.runtime,
        },
      })
    } catch {
      if (attempt === 0) {
        await new Promise((resolve) => setTimeout(resolve, 250))
        continue
      }
      return NextResponse.json(
        {
          code: "engine_unreachable",
          detail: "Local engine is unavailable after two connection attempts.",
          engineOrigin: target.origin,
        },
        { status: 503, headers: noStore },
      )
    }
  }

  return NextResponse.json(
    {
      code: "engine_unreachable",
      detail: "Local engine is unavailable after two connection attempts.",
      engineOrigin: target.origin,
    },
    { status: 503, headers: noStore },
  )
}
