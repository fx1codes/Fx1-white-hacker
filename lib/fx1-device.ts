import { getFx1AccountId } from "./fx1-account.ts"

if (typeof window !== "undefined") {
  throw new Error("FX1 device credentials are server-only.")
}

export type Fx1DeviceCredential = {
  accountId: string
  deviceId: string
  deviceToken: string
}

export type Fx1DeviceConfiguration =
  | { state: "missing" }
  | { state: "incomplete" }
  | { state: "invalid" }
  | { state: "configured"; credential: Fx1DeviceCredential }

const DEVICE_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const DEVICE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43,128}$/

export function readFx1DeviceConfiguration(): Fx1DeviceConfiguration {
  const accountConfigured = Boolean(process.env.FX1_ACCOUNT_ID?.trim())
  const deviceId = process.env.FX1_DEVICE_ID?.trim() || ""
  const deviceToken = process.env.FX1_DEVICE_TOKEN?.trim() || ""
  const anyConfigured = accountConfigured || Boolean(deviceId) || Boolean(deviceToken)
  if (!anyConfigured) return { state: "missing" }
  if (!accountConfigured || !deviceId || !deviceToken) return { state: "incomplete" }
  if (!DEVICE_ID_PATTERN.test(deviceId) || !DEVICE_TOKEN_PATTERN.test(deviceToken)) {
    return { state: "invalid" }
  }
  try {
    return { state: "configured", credential: { accountId: getFx1AccountId(), deviceId, deviceToken } }
  } catch {
    return { state: "invalid" }
  }
}
