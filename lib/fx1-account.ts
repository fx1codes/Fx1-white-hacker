import { createHash } from "node:crypto"
import { configuredAdminEmail } from "./admin-identity.ts"

if (typeof window !== "undefined") {
  throw new Error("FX1 account identity is server-only.")
}

export function getFx1AccountId(): string {
  const configuredAccountId = process.env.FX1_ACCOUNT_ID
  if (configuredAccountId !== undefined) {
    const accountId = configuredAccountId.trim()
    if (!/^fx1_[a-f0-9]{64}$/.test(accountId)) {
      throw new Error("FX1_ACCOUNT_ID must use the format fx1_<64 lowercase hex characters>.")
    }
    return accountId
  }
  const ownerEmail = configuredAdminEmail()
  if (!ownerEmail) {
    throw new Error("FX1_ACCOUNT_ID or FX1_ADMIN_EMAIL must be configured to map the FX1 owner identity.")
  }
  const digest = createHash("sha256")
    .update(`fx1-account-v1\0${ownerEmail}`, "utf8")
    .digest("hex")
  return `fx1_${digest}`
}

export type OwnerIdentityMapping = {
  ownerEmail: string | null
  accountId: string | null
  accountSource: "configured" | "derived" | "unavailable"
  deviceId: string | null
  deviceConfigured: boolean
}

/** Describes the WHITE HACKER -> SHADOWCORE owner mapping without exposing secrets. */
export function describeOwnerIdentityMapping(): OwnerIdentityMapping {
  const ownerEmail = configuredAdminEmail()
  const deviceId = process.env.FX1_DEVICE_ID?.trim() || null
  let accountId: string | null = null
  let accountSource: OwnerIdentityMapping["accountSource"] = "unavailable"
  try {
    accountId = getFx1AccountId()
    accountSource = process.env.FX1_ACCOUNT_ID !== undefined ? "configured" : "derived"
  } catch {
    accountId = null
  }
  return {
    ownerEmail,
    accountId,
    accountSource,
    deviceId,
    deviceConfigured: Boolean(deviceId && process.env.FX1_DEVICE_TOKEN?.trim()),
  }
}
