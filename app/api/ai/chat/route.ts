import { NextRequest, NextResponse } from "next/server";

import { routeRequest } from "@/lib/ai/router";

export async function GET() {
  return NextResponse.json({
    providers: ["openai", "anthropic", "gemini", "ollama"],
    note: "The AI gateway supports provider-aware routing with explicit failures rather than silent substitution.",
  });
}

export async function POST(request: NextRequest) {
  try {
    const body = (await request.json()) as {
      messages?: Array<{ role: "user" | "assistant" | "system"; content: string }>;
      provider?: "openai" | "anthropic" | "gemini" | "ollama" | "auto";
      model?: string;
      localOnly?: boolean;
      allowFallback?: boolean;
    };

    const defaultMessages: Array<{ role: "user" | "assistant" | "system"; content: string }> = [
      { role: "user", content: "Security operations overview" },
    ];
    const messages: Array<{ role: "user" | "assistant" | "system"; content: string }> = body.messages?.length
      ? body.messages
      : defaultMessages;
    const result = await routeRequest({
      messages,
      provider: body.provider,
      model: body.model,
      localOnly: body.localOnly,
      allowFallback: body.allowFallback,
    });

    return NextResponse.json(result, { status: 200 });
  } catch (error) {
    const message = error instanceof Error ? error.message : "AI routing request failed.";
    return NextResponse.json({ error: message }, { status: 400 });
  }
}
