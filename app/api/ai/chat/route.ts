import { NextRequest, NextResponse } from "next/server.js";

import { routeRequest } from "../../../../lib/ai/router.ts";
import { isAdminRequestAuthenticated } from "../../../../lib/admin-session.ts";
import { callShadowcoreLearning, hasAnyShadowcoreServiceConfiguration, isShadowcoreFallbackAllowed } from "../../../../lib/shadowcore-client.ts";
import { readFx1DeviceConfiguration } from "../../../../lib/fx1-device.ts";
import { MAX_CHAT_BODY_BYTES, parseChatRequestBody } from "../../../../lib/ai/chat-contract.ts";

export async function GET(request: NextRequest) {
  if (!isAdminRequestAuthenticated(request)) {
    return NextResponse.json({ error: "Administrator authentication required." }, { status: 401 });
  }
  return NextResponse.json({
    providers: ["openai", "anthropic", "gemini", "ollama"],
    note: "The AI gateway supports provider-aware routing with explicit failures rather than silent substitution.",
  });
}

export async function POST(request: NextRequest) {
  if (!isAdminRequestAuthenticated(request)) {
    return NextResponse.json({ error: "Administrator authentication required." }, { status: 401 });
  }
  try {
    const declaredLength = Number(request.headers.get("content-length") ?? 0);
    if (declaredLength > MAX_CHAT_BODY_BYTES) return NextResponse.json({ error: "Request body is too large." }, { status: 413 });
    const rawBody = await request.text();
    if (new TextEncoder().encode(rawBody).byteLength > MAX_CHAT_BODY_BYTES) return NextResponse.json({ error: "Request body is too large." }, { status: 413 });
    let parsed: unknown;
    try { parsed = JSON.parse(rawBody); } catch { return NextResponse.json({ error: "Request body must be valid JSON." }, { status: 400 }); }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return NextResponse.json({ error: "Invalid chat request." }, { status: 400 });
    const body = parsed as {
      messages?: unknown;
      provider?: "openai" | "anthropic" | "gemini" | "ollama" | "auto";
      model?: string;
      localOnly?: boolean;
      allowFallback?: boolean;
    };

    const contract = parseChatRequestBody(rawBody);
    const messages = contract?.messages;
    if (!messages) return NextResponse.json({ error: "Messages must contain 1–20 user/assistant entries, end with a user message, and stay within per-message limits." }, { status: 400 });
    if (body.provider === "auto") {
      const requestId = crypto.randomUUID();
      const deviceConfiguration = readFx1DeviceConfiguration();
      const centralBrainConfigured = hasAnyShadowcoreServiceConfiguration() || deviceConfiguration.state !== "missing";
      if (centralBrainConfigured && deviceConfiguration.state !== "configured") {
        return NextResponse.json({ error: `SHADOWCORE device credentials are ${deviceConfiguration.state}. Complete administrator enrollment; local AI fallback is disabled while SHADOWCORE is configured.`, requestId }, { status: 503 });
      }
      const brain = !centralBrainConfigured
        ? { state: "not_configured" as const }
        : deviceConfiguration.state === "configured"
        ? await (async () => {
        const prompt = messages.map((message) => `${message.role}: ${message.content}`).join("\n\n").slice(-12_000);
        return callShadowcoreLearning("brain/query", {
          ...deviceConfiguration.credential, requestId,
          userContext: "authenticated FX1 administrator", prompt,
        });
      })()
        : { state: "configuration_error" as const };

      if (brain.state === "response") {
        const payload = brain.payload;
        if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
          return NextResponse.json({ error: "SHADOWCORE returned an invalid Brain response.", requestId }, { status: 502 });
        }
        const responseBody = payload as {
          requestId?: unknown;
          interactionId?: unknown;
          message?: { content?: unknown; providerUsed?: unknown; modelUsed?: unknown };
        };
        const content = responseBody.message?.content;
        const validResponse = typeof responseBody.requestId === "string" && responseBody.requestId.length > 0 &&
          responseBody.requestId === requestId && typeof responseBody.interactionId === "string" &&
          responseBody.interactionId.length > 0 && typeof content === "string" && content.trim().length > 0 &&
          (responseBody.message?.providerUsed === undefined || typeof responseBody.message.providerUsed === "string") &&
          (responseBody.message?.modelUsed === undefined || typeof responseBody.message.modelUsed === "string");
        if (!validResponse) {
          return NextResponse.json({ error: "SHADOWCORE returned an invalid or uncorrelated Brain response.", requestId }, { status: 502 });
        }
        return NextResponse.json({ content, provider: responseBody.message?.providerUsed ?? "shadowcore-brain", model: responseBody.message?.modelUsed ?? "selected-by-shadowcore", requestId, interactionId: responseBody.interactionId, backend: "shadowcore" });
      }

      if (centralBrainConfigured && brain.state === "not_configured") {
        return NextResponse.json({ error: "SHADOWCORE service configuration is incomplete; local AI fallback is disabled while SHADOWCORE is configured.", requestId }, { status: 503 });
      }

      if (!isShadowcoreFallbackAllowed(brain)) {
        const status = brain.state === "rate_limited" ? 429 : 502;
        const error = brain.state === "authentication_failed" || brain.state === "permission_denied"
          ? "SHADOWCORE service authorization failed."
          : brain.state === "invalid_request"
            ? "SHADOWCORE rejected the Brain request."
            : brain.state === "endpoint_not_found"
              ? "SHADOWCORE Brain endpoint is unavailable."
              : brain.state === "rate_limited"
                ? "SHADOWCORE Brain is rate limited."
                : brain.state === "configuration_error"
                  ? "SHADOWCORE service configuration is invalid."
                  : brain.state === "protocol_error"
                    ? "SHADOWCORE returned an invalid Brain response."
                    : "SHADOWCORE rejected the Brain request.";
        return NextResponse.json({ error, requestId }, { status });
      }
      if (body.allowFallback === false) {
        return NextResponse.json({ error: "SHADOWCORE Brain is unavailable and fallback is disabled.", requestId }, { status: 503 });
      }
    }
    const result = await routeRequest({
      messages,
      provider: body.provider,
      model: body.model,
      localOnly: body.localOnly,
      allowFallback: body.allowFallback,
    });

    return NextResponse.json({ ...result, backend: "white-hacker-provider" }, { status: 200 });
  } catch (error) {
    const message = error instanceof Error ? error.message : "AI routing request failed.";
    return NextResponse.json({ error: message }, { status: 400 });
  }
}
