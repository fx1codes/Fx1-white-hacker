import { createHash } from "node:crypto"
import { ADMIN_EMAIL } from "./admin-session.ts"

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
  const digest = createHash("sha256")
    .update(`fx1-account-v1\0${ADMIN_EMAIL.trim().toLowerCase()}`, "utf8")
    .digest("hex")
  return `fx1_${digest}`
}
