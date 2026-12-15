if (typeof window !== "undefined") {
  throw new Error("FX1 account identity is server-only.")
}

export function getFx1AccountId(): string {
  const accountId = process.env.FX1_ACCOUNT_ID?.trim() || ""
  if (!/^fx1_[a-f0-9]{64}$/.test(accountId)) {
    throw new Error("FX1_ACCOUNT_ID must be set to the administrator-authorized fx1_<64 lowercase hex characters> account.")
  }
  return accountId
}
