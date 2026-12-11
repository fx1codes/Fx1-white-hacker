import { createHash } from "node:crypto"
import { ADMIN_EMAIL } from "./admin-session.ts"

if (typeof window !== "undefined") {
  throw new Error("FX1 account identity is server-only.")
}

export function getFx1AccountId(): string {
  const digest = createHash("sha256")
    .update(`fx1-account-v1\0${ADMIN_EMAIL.trim().toLowerCase()}`, "utf8")
    .digest("hex")
  return `fx1_${digest}`
}
