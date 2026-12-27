#!/usr/bin/env node
/**
 * Generates an Ed25519 key pair for the WHITE HACKER -> SHADOWCORE signed
 * service channel (FX1-SERVICE-REQUEST-V1).
 *
 * Run locally in your own terminal. The private key is printed only here:
 * never commit it, paste it into chat, or place it in browser code. The public
 * key is what a SHADOWCORE administrator provisions.
 *
 * Usage: pnpm shadowcore:keygen [keyId]
 */
import { createHash, generateKeyPairSync } from "node:crypto"

const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/
const keyId = (process.argv[2] ?? `white-hacker-${new Date().toISOString().slice(0, 10)}`).trim()

if (!KEY_ID_PATTERN.test(keyId)) {
  console.error("Key ID must be 1-80 characters of [A-Za-z0-9._-] and start with a letter or digit.")
  process.exit(1)
}

const { privateKey, publicKey } = generateKeyPairSync("ed25519")
const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString().trim()
const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString().trim()
const fingerprint = `sha256:${createHash("sha256").update(publicKey.export({ type: "spki", format: "der" })).digest("hex")}`
const expiresAt = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString()

console.log("WHITE HACKER -> SHADOWCORE Ed25519 service key")
console.log("==================================================")
console.log(`keyId: ${keyId}`)
console.log(`public key fingerprint: ${fingerprint}`)
console.log(`suggested expiresAt (SHADOWCORE allows at most 365 days): ${expiresAt}`)
console.log("")
console.log("1. WHITE HACKER server environment (secret, server-only):")
console.log(`SHADOWCORE_SERVICE_KEY_ID=${keyId}`)
console.log("SHADOWCORE_SERVICE_PRIVATE_KEY<<'PEM'")
console.log(privatePem)
console.log("PEM")
console.log("")
console.log("   One-line form for .env files (escaped newlines):")
console.log(`SHADOWCORE_SERVICE_PRIVATE_KEY="${privatePem.replace(/\n/g, "\\n")}"`)
console.log("")
console.log("2. SHADOWCORE public key to provision as a SHADOWCORE administrator:")
console.log(publicPem)
console.log("")
console.log("3. Provision it in SHADOWCORE (uses your SHADOWCORE operator session token, not a service key):")
console.log(`curl -X POST "$SHADOWCORE_ORIGIN/api/settings/service-integrations/white-hacker/keys" \\`)
console.log(`  -H "Authorization: Bearer $SHADOWCORE_ADMIN_TOKEN" \\`)
console.log(`  -H "Content-Type: application/json" \\`)
console.log(`  --data '${JSON.stringify({ keyId, publicKeyPem: publicPem, expiresAt })}'`)
console.log("")
console.log("4. Still required on the WHITE HACKER side: SHADOWCORE_ORIGIN and the FX1 device credential")
console.log("   (FX1_DEVICE_ID, FX1_DEVICE_TOKEN, FX1_ACCOUNT_ID) enrolled by the FX1 account owner in SHADOWCORE.")
console.log("   Environment variables or the Settings & integrations portal will validate each value before use.")
console.log("")
console.log("5. Optional irreversible delete permission (SHADOWCORE PR #15): learning:delete is NOT granted by")
console.log("   default and existing keys do not inherit it. Only an FX1 account owner may add it by provisioning")
console.log("   an account-scoped key with accountId and an explicit permissions array that includes")
console.log("   'learning:delete' (together with the standard permissions the deployment needs).")
