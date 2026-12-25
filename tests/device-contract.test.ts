import test from "node:test"
import assert from "node:assert/strict"
import { generateKeyPairSync, randomUUID } from "node:crypto"
import {
  deriveConnectionState,
  generatePairingCode,
  hashPairingCode,
  isDeviceKey,
  normalizePairingCode,
  pairingCodeMatches,
  validateDeviceInput,
  validateDevicePublicKey,
} from "../lib/device-contract.ts"

test("pairing codes are human-transcribable and hash-verified", () => {
  const code = generatePairingCode()
  assert.match(code, /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/)
  const hash = hashPairingCode(code)
  assert.equal(pairingCodeMatches(code, hash), true)
  assert.equal(pairingCodeMatches(code.toLowerCase(), hash), true)
  assert.equal(pairingCodeMatches(code.replace("-", " "), hash), true)
  assert.equal(pairingCodeMatches("AAAA-BBBB", hash), false)
  assert.equal(normalizePairingCode("abcd-2345"), "ABCD2345")
})

test("pairing code comparison rejects malformed codes and wrong lengths", () => {
  const hash = hashPairingCode("ABCD-2345")
  assert.equal(pairingCodeMatches("ABC", hash), false)
  assert.equal(pairingCodeMatches("ABCD-23456", hash), false)
  assert.equal(pairingCodeMatches("ABCD-2345", "not-hex"), false)
})

test("device registration input is validated against supported platforms and variants", () => {
  assert.equal(validateDeviceInput({ name: "Office laptop", platform: "windows", platformDetail: "Windows 11", osVersion: "24H2" }).ok, true)
  assert.equal(validateDeviceInput({ name: "", platform: "windows", platformDetail: "Windows 11", osVersion: "24H2" }).ok, false)
  assert.equal(validateDeviceInput({ name: "Phone", platform: "android", platformDetail: "iPhone", osVersion: "19" }).ok, false)
  assert.equal(validateDeviceInput({ name: "TV", platform: "other", platformDetail: "Smart TV", osVersion: "1.0" }).ok, true)
  assert.equal(validateDeviceInput({ name: "Box", platform: "toaster", platformDetail: "toaster", osVersion: "1" }).ok, false)
  assert.equal(validateDeviceInput({ name: "Box", platform: "linux", platformDetail: "Kali Linux", osVersion: "x".repeat(61) }).ok, false)
})

test("device keys must be UUIDs and public keys must be Ed25519", () => {
  assert.equal(isDeviceKey(randomUUID()), true)
  assert.equal(isDeviceKey("device-test"), false)
  const { publicKey } = generateKeyPairSync("ed25519")
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString()
  const accepted = validateDevicePublicKey(pem)
  assert.equal(accepted.ok, true)
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }).toString()
  assert.equal(validateDevicePublicKey(rsa).ok, false)
  assert.equal(validateDevicePublicKey("not-a-key").ok, false)
  assert.equal(validateDevicePublicKey(null).ok, true)
})

test("connection state treats stale or revoked devices as offline", () => {
  const now = 1_800_000_000_000
  assert.equal(deriveConnectionState({ status: "authorized", lastSeenAt: new Date(now - 60_000).toISOString() }, now), "online")
  assert.equal(deriveConnectionState({ status: "authorized", lastSeenAt: new Date(now - 600_000).toISOString() }, now), "offline")
  assert.equal(deriveConnectionState({ status: "revoked", lastSeenAt: new Date(now).toISOString() }, now), "offline")
  assert.equal(deriveConnectionState({ status: "paired", lastSeenAt: null }, now), "offline")
})
