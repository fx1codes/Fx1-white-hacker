import test from "node:test"
import assert from "node:assert/strict"
import {
  decryptAesGcm,
  decryptRsaOaep,
  derivePbkdf2AesKey,
  digestSha256,
  encryptAesGcm,
  encryptRsaOaep,
  generateAesGcmKey,
  generateEcdsaKeyPair,
  generateHmacKey,
  generateRsaOaepKeyPair,
  signEcdsa,
  signHmac,
  verifyEcdsa,
  verifyHmac,
} from "../lib/crypto-lab.ts"

const sample = "FX1 synthetic cryptography test data."

test("AES-GCM encrypts and decrypts with a non-exportable key and rejects tampering", async () => {
  const key = await generateAesGcmKey()
  const payload = await encryptAesGcm(key, sample)

  assert.equal(key.extractable, false)
  assert.notEqual(new TextDecoder().decode(payload.ciphertext), sample)
  assert.equal(await decryptAesGcm(key, payload), sample)

  const tampered = { ...payload, ciphertext: new Uint8Array(payload.ciphertext) }
  tampered.ciphertext[0] ^= 1
  await assert.rejects(decryptAesGcm(key, tampered))
})

test("RSA-OAEP round-trips the bounded synthetic sample without exporting its private key", async () => {
  const keys = await generateRsaOaepKeyPair()
  const ciphertext = await encryptRsaOaep(keys.publicKey, sample)

  assert.equal(keys.privateKey.extractable, false)
  assert.equal(await decryptRsaOaep(keys.privateKey, ciphertext), sample)
  await assert.rejects(encryptRsaOaep(keys.publicKey, "x".repeat(191)), /190 bytes or fewer/)
})

test("ECDSA verifies signed data and rejects a different message", async () => {
  const keys = await generateEcdsaKeyPair()
  const signature = await signEcdsa(keys.privateKey, sample)

  assert.equal(keys.privateKey.extractable, false)
  assert.equal(await verifyEcdsa(keys.publicKey, sample, signature), true)
  assert.equal(await verifyEcdsa(keys.publicKey, `${sample} changed`, signature), false)
})

test("HMAC verifies only the authenticated message", async () => {
  const key = await generateHmacKey()
  const signature = await signHmac(key, sample)

  assert.equal(key.extractable, false)
  assert.equal(await verifyHmac(key, sample, signature), true)
  assert.equal(await verifyHmac(key, `${sample} changed`, signature), false)
})

test("SHA-256 returns the known digest of the synthetic sample", async () => {
  assert.equal(
    await digestSha256(sample),
    "04f71a9b96db1f2caf0c5b763ba644f1b43134bb981df932dd556ddafacfca67",
  )
})

test("PBKDF2 derives distinct non-exportable AES keys using fresh salts", async () => {
  const first = await derivePbkdf2AesKey(sample)
  const second = await derivePbkdf2AesKey(sample)

  assert.equal(first.key.extractable, false)
  assert.notDeepEqual(first.salt, second.salt)
  const payload = await encryptAesGcm(first.key, sample)
  await assert.rejects(decryptAesGcm(second.key, payload))
})
