import test from "node:test"
import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { generateKeyPairSync } from "node:crypto"
import { mkdtempSync, readFileSync, statSync, writeFileSync, existsSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { evaluateShadowcoreConfig } from "../lib/shadowcore-config.ts"

const SCRIPT = path.resolve("scripts/import-shadowcore-key.mjs")
const GENERATED_KEY_ID = "white-hacker-5682645665f0"

const { privateKey, publicKey } = generateKeyPairSync("ed25519")
const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString().trim()
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString().trim()
const { publicKey: otherPublicKey } = generateKeyPairSync("ed25519")
const otherPublicKeyPem = otherPublicKey.export({ type: "spki", format: "pem" }).toString().trim()
const { privateKey: rsaPrivateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 })
const rsaPem = rsaPrivateKey.export({ type: "pkcs8", format: "pem" }).toString().trim()

function workdir() {
  return mkdtempSync(path.join(tmpdir(), "shadowcore-key-import-"))
}

function run(args: string[]) {
  return spawnSync(process.execPath, [SCRIPT, ...args], { encoding: "utf8" })
}

function readEnvValue(contents: string, name: string): string | undefined {
  const line = contents.split(/\r?\n/).find((entry) => entry.startsWith(`${name}=`))
  if (!line) return undefined
  let value = line.slice(name.length + 1)
  if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1).replace(/\\n/g, "\n")
  return value
}

test("the import script writes the generated key into .env.local without displaying private material", () => {
  const dir = workdir()
  const keyFile = path.join(dir, "service-private.pem")
  const publicFile = path.join(dir, "service-public.pem")
  const envFile = path.join(dir, ".env.local")
  writeFileSync(keyFile, `${privateKeyPem}\n`, { mode: 0o600 })
  writeFileSync(publicFile, `${publicKeyPem}\n`)
  writeFileSync(
    envFile,
    [
      "FX1_ADMIN_EMAIL=owner@example.test",
      "SHADOWCORE_SERVICE_KEY_ID=old-key",
      "SHADOWCORE_SERVICE_PRIVATE_KEY=\"-----BEGIN OLD KEY-----",
      `${"A".repeat(64)}`,
      "-----END OLD KEY-----\"",
      "FX1_SESSION_SECRET=\"keep-me\"",
      "",
    ].join("\n"),
  )

  const result = run([
    "--key-file", keyFile,
    "--key-id", GENERATED_KEY_ID,
    "--public-key-file", publicFile,
    "--target-env", envFile,
  ])
  assert.equal(result.status, 0, result.stderr)
  const privateBody = privateKeyPem.split("\n")[1]
  assert.equal(result.stdout.includes(privateBody), false)
  assert.equal(result.stdout.includes("BEGIN PRIVATE KEY"), false)
  assert.match(result.stdout, /Pair verification against --public-key-file: MATCH/)
  assert.match(result.stdout, /Public key fingerprint: sha256:[a-f0-9]{64}/)
  assert.equal(result.stdout.includes("BEGIN PUBLIC KEY"), true)

  const contents = readFileSync(envFile, "utf8")
  assert.equal(contents.includes("FX1_ADMIN_EMAIL=owner@example.test"), true)
  assert.equal(contents.includes("FX1_SESSION_SECRET=\"keep-me\""), true)
  assert.equal(contents.includes("old-key"), false)
  assert.equal(contents.includes("OLD KEY"), false)
  assert.equal(contents.split(/\r?\n/).filter((line) => line.startsWith("SHADOWCORE_SERVICE_KEY_ID=")).length, 1)
  assert.equal(contents.split(/\r?\n/).filter((line) => line.startsWith("SHADOWCORE_SERVICE_PRIVATE_KEY=")).length, 1)
  assert.equal(readEnvValue(contents, "SHADOWCORE_SERVICE_KEY_ID"), GENERATED_KEY_ID)

  const importedPrivateKey = readEnvValue(contents, "SHADOWCORE_SERVICE_PRIVATE_KEY")
  assert.equal(importedPrivateKey?.startsWith("-----BEGIN PRIVATE KEY-----"), true)
  assert.equal(importedPrivateKey, privateKeyPem)

  // The imported values pass the same validation the server uses.
  const evaluation = evaluateShadowcoreConfig(
    {
      NODE_ENV: "production",
      SHADOWCORE_ORIGIN: "https://shadowcore.example.test",
      SHADOWCORE_SERVICE_KEY_ID: GENERATED_KEY_ID,
      SHADOWCORE_SERVICE_PRIVATE_KEY: importedPrivateKey,
    },
    {},
  )
  assert.equal(evaluation.serviceChannel.configured, true)
  assert.equal(evaluation.invalid.length, 0)
  assert.equal(evaluation.publicKeyPem?.trim(), publicKeyPem)

  if (process.platform !== "win32") {
    assert.equal(statSync(envFile).mode & 0o777, 0o600)
  }
})

test("the import script refuses a mismatched public key and leaves the env file untouched", () => {
  const dir = workdir()
  const keyFile = path.join(dir, "service-private.pem")
  const publicFile = path.join(dir, "service-public.pem")
  const envFile = path.join(dir, ".env.local")
  writeFileSync(keyFile, privateKeyPem)
  writeFileSync(publicFile, otherPublicKeyPem)
  writeFileSync(envFile, "FX1_ADMIN_EMAIL=owner@example.test\n")

  const result = run([
    "--key-file", keyFile,
    "--key-id", GENERATED_KEY_ID,
    "--public-key-file", publicFile,
    "--target-env", envFile,
  ])
  assert.equal(result.status, 1)
  assert.match(result.stderr, /MISMATCH/)
  assert.equal(readFileSync(envFile, "utf8"), "FX1_ADMIN_EMAIL=owner@example.test\n")
})

test("the import script rejects invalid key IDs, non-Ed25519 keys and tracked env files", () => {
  const dir = workdir()
  const keyFile = path.join(dir, "service-private.pem")
  const rsaFile = path.join(dir, "rsa-private.pem")
  writeFileSync(keyFile, privateKeyPem)
  writeFileSync(rsaFile, rsaPem)

  const badKeyId = run(["--key-file", keyFile, "--key-id", "bad key id"])
  assert.equal(badKeyId.status, 1)
  assert.match(badKeyId.stderr, /key ID/)

  const rsa = run(["--key-file", rsaFile, "--key-id", GENERATED_KEY_ID])
  assert.equal(rsa.status, 1)
  assert.match(rsa.stderr, /Ed25519/)

  const tracked = run(["--key-file", keyFile, "--key-id", GENERATED_KEY_ID, "--target-env", path.join(dir, ".env.example")])
  assert.equal(tracked.status, 1)
  assert.match(tracked.stderr, /Refusing to write/)
  assert.equal(existsSync(path.join(dir, ".env.example")), false)
})

test("the import script validates without touching any environment file when --target-env is omitted", () => {
  const dir = workdir()
  const keyFile = path.join(dir, "service-private.pem")
  writeFileSync(keyFile, privateKeyPem)

  const result = run(["--key-file", keyFile, "--key-id", GENERATED_KEY_ID])
  assert.equal(result.status, 0, result.stderr)
  assert.match(result.stdout, /Environment file: not modified/)
  assert.equal(result.stdout.includes(privateKeyPem.split("\n")[1]), false)
  assert.equal(result.stdout.includes("Pair verification against --public-key-file: skipped"), true)
})
