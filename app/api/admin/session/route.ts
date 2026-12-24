import { NextResponse } from "next/server"
import { getCurrentAdminSession } from "../../../../lib/admin-auth"

export async function GET() {
  const session = await getCurrentAdminSession()
  return NextResponse.json(
    session
      ? {
          authenticated: true,
          email: session.email,
          role: "admin",
          expiresAt: new Date(session.expiresAt * 1000).toISOString(),
          rememberedDevice: session.deviceId !== null,
        }
      : { authenticated: false },
    { headers: { "Cache-Control": "no-store" } },
  )
}
