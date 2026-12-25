#!/usr/bin/env node
/**
 * Imports an existing Ed25519 PKCS#8 private key for the WHITE HACKER ->
 * SHADOWCORE signed service channel into the ignored local environment file.
 *
 * The private key value is never printed. Only the key ID, the derived public
 * key, its SHA-256 fingerprint and the pair-match result are displayed.
 *
 * Usage:
 *   node scripts/import-shadowcore-key.mjs \
 *     --key-file C:\Users\User\SHADOWCORE-WHITE-HACKER-KEYS\service-private.pem \
 *     --key-id white-hacker-5682645665f0 \
 *     [--public-key-file C:\Users\User\SHADOWCORE-WHITE-HACKER-KEYS\service-public.pem] \
 *     [--target-env .env.local]
 *
 * Without --target-env the script only validates the key and verifies the pair.
 */
import { createHash, createPrivateKey, createPublicKey } from "node:crypto"
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs"
import path from "node:path"

const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/
const MAX_KEY_BYTES = 8_192
const ALLOWED_ENV_FILES = new Set([".env", ".env.local", ".env.development.local", ".env.production.local"])
const HELP = `Imports a SHADOWCORE Ed25519 service private key without displaying it.

Options:
  --key-file <path>        Ed25519 PKCS#8 PEM private key file (required)
  --key-id <id>            SHADOWCORE service key ID (or SHADOWCORE_SERVICE_KEY_ID)
  --public-key-file <path> Optional public key PEM to verify the pair matches
  --target-env <path>        Optional .env file to update (.env, .env.local, .env.development.local, .env.production.local)
  --help                   Show this help

Exit codes: 0 success, 1 invalid key, key ID or pair mismatch.`

function fail(message, code = 1) {
  console.error(`Error: ${message}`)
  process.exit(code)
}

function parseArgs(argv) {
  const args = {}
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index]
    if (token === "--help" || token === "-h") {
      args.help = true
      continue
    }
    if (!token.startsWith("--")) fail(`Unexpected argument: ${token}`)
    const [name, inline] = token.slice(2).split("=", 2)
    if (!["key-file", "key-id", "public-key-file", "target-env"].includes(name)) {
      fail(`Unknown option: --${name}`)
    }
    const value = inline ?? argv[index + 1]
    if (inline === undefined) index += 1
    if (!value || (inline === undefined && value.startsWith("--"))) fail(`Option --${name} requires a value.`)
    args[name] = value
  }
  return args
}

function readTextFile(filePath, label) {
  const resolved = path.resolve(filePath)
  if (!existsSync(resolved)) fail(`${label} was not found: ${resolved}`)
  try {
    return readFileSync(resolved, "utf8")
  } catch (error) {
    fail(`${label} could not be read (${error && typeof error === "object" && "code" in error ? error.code : "unknown error"}).`)
  }
}

function normalizePem(text) {
  return text.replace(/\\n/g, "\n").replace(/\r\n/g, "\n").trim()
}

function loadPrivateKey(filePath) {
  const pem = normalizePem(readTextFile(filePath, "Private key file"))
  if (!pem) fail("The private key file is empty.")
  if (pem.length > MAX_KEY_BYTES) fail("The private key file is too large to be a single Ed25519 PKCS#8 PEM.")
  if (!pem.includes("-----BEGIN PRIVATE KEY-----")) {
    fail("The private key must be an unencrypted PKCS#8 PEM beginning with -----BEGIN PRIVATE KEY-----.")
  }
  let key
  try {
    key = createPrivateKey(pem)
  } catch {
    fail("The private key could not be parsed as a PKCS#8 private key.")
  }
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") {
    fail("The private key must be an Ed25519 key.")
  }
  return { pem, key }
}

function publicKeyInfo(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" })
  return {
    der,
    pem: publicKey.export({ type: "spki", format: "pem" }).toString().trim(),
    fingerprint: `sha256:${createHash("sha256").update(der).digest("hex")}`,
  }
}

function loadPublicKey(filePath) {
  const pem = normalizePem(readTextFile(filePath, "Public key file"))
  if (!pem) fail("The public key file is empty.")
  if (!pem.includes("-----BEGIN PUBLIC KEY-----")) {
    fail("The public key must be an SPKI PEM beginning with -----BEGIN PUBLIC KEY-----.")
  }
  let key
  try {
    key = createPublicKey(pem)
  } catch {
    fail("The public key could not be parsed as an SPKI public key.")
  }
  if (key.type !== "public" || key.asymmetricKeyType !== "ed25519") {
    fail("The public key must be an Ed25519 public key.")
  }
  return publicKeyInfo(key)
}

function escapeEnvValue(value) {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n")
}

function isContinuationLine(line) {
  return /^\s*-----/.test(line) || /^\s*[A-Za-z0-9+/=]{20,}\s*$/.test(line)
}

function upsertEnvFile(filePath, entries) {
  const absolute = path.resolve(filePath)
  const base = path.basename(absolute)
  if (!ALLOWED_ENV_FILES.has(base)) {
    fail(`Refusing to write to ${base}. Use a local env file such as .env.local; never write secrets to a tracked file such as .env.example.`)
  }
  const existing = existsSync(absolute) ? readFileSync(absolute, "utf8") : ""
  const managed = new Set(entries.map((entry) => entry.name))
  const output = []
  let skipping = false
  for (const line of existing.split(/\r?\n/)) {
    if (skipping) {
      if (isContinuationLine(line)) continue
      skipping = false
    }
    const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line)
    if (match && managed.has(match[1])) {
      skipping = true
      continue
    }
    output.push(line)
  }
  while (output.length > 0 && output[output.length - 1].trim() === "") output.pop()
  output.push(...entries.map((entry) => `${entry.name}=${entry.value}`))
  try {
    writeFileSync(absolute, `${output.join("\n")}\n`, { encoding: "utf8", mode: 0o600 })
    chmodSync(absolute, 0o600)
  } catch (error) {
    fail(`The env file could not be written (${error && typeof error === "object" && "code" in error ? error.code : "unknown error"}).`)
  }
  return absolute
}

const args = parseArgs(process.argv.slice(2))
if (args.help) {
  console.log(HELP)
  process.exit(0)
}

if (!args["key-file"]) fail("--key-file is required.")
const keyId = (args["key-id"] ?? process.env.SHADOWCORE_SERVICE_KEY_ID ?? "").trim()
if (!keyId) fail("Provide --key-id (for example white-hacker-5682645665f0) or set SHADOWCORE_SERVICE_KEY_ID.")
if (!KEY_ID_PATTERN.test(keyId)) {
  fail("The key ID must be 1-80 characters of [A-Za-z0-9._-] and start with a letter or digit.")
}

const { pem: privatePem, key: privateKey } = loadPrivateKey(args["key-file"])
const derived = publicKeyInfo(createPublicKey(privateKey))

let pairState = "skipped"
if (args["public-key-file"]) {
  const expected = loadPublicKey(args["public-key-file"])
  if (!expected.der.equals(derived.der)) {
    console.error("Pair verification: MISMATCH")
    console.error(`Provided public key fingerprint: ${expected.fingerprint}`)
    console.error(`Derived public key fingerprint:  ${derived.fingerprint}`)
    console.error("The private key does not match the provided public key. Nothing was written.")
    process.exit(1)
  }
  pairState = "MATCH"
}

const envFile = args["target-env"] ? path.resolve(args["target-env"]) : null
if (envFile) {
  upsertEnvFile(envFile, [
    { name: "SHADOWCORE_SERVICE_KEY_ID", value: keyId },
    { name: "SHADOWCORE_SERVICE_PRIVATE_KEY", value: `"${escapeEnvValue(privatePem)}"` },
  ])
}

console.log("WHITE HACKER -> SHADOWCORE service key import")
console.log("==================================================")
console.log(`keyId: ${keyId}`)
console.log("Private key: valid Ed25519 PKCS#8 PEM (value not displayed)")
console.log(`Public key fingerprint: ${derived.fingerprint}`)
console.log(`Pair verification against --public-key-file: ${pairState}`)
console.log("")
console.log("Derived public key (safe to share with a SHADOWCORE administrator):")
console.log(derived.pem)
console.log("")
if (envFile) {
  console.log(`Environment file: ${envFile} updated with SHADOWCORE_SERVICE_KEY_ID and SHADOWCORE_SERVICE_PRIVATE_KEY.`)
  console.log("The private key was not printed. Keep the env file private and never commit it.")
} else {
  console.log("Environment file: not modified. Re-run with --target-env .env.local to import the key.")
}
