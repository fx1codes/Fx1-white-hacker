const encoder = new TextEncoder()
const decoder = new TextDecoder()

export const RSA_OAEP_MAX_BYTES = 190
export const PBKDF2_SHA256_ITERATIONS = 600_000

export interface AesGcmPayload {
  iv: Uint8Array
  ciphertext: Uint8Array
}

function getCrypto(): Crypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto is unavailable in this browser context.")
  }
  return globalThis.crypto
}

function toBufferSource(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength)
  new Uint8Array(buffer).set(bytes)
  return buffer
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
}

export async function generateAesGcmKey(): Promise<CryptoKey> {
  return getCrypto().subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"])
}

export async function encryptAesGcm(key: CryptoKey, plaintext: string): Promise<AesGcmPayload> {
  const cryptoApi = getCrypto()
  const iv = cryptoApi.getRandomValues(new Uint8Array(12))
  const ciphertext = await cryptoApi.subtle.encrypt(
    { name: "AES-GCM", iv: toBufferSource(iv) },
    key,
    toBufferSource(encoder.encode(plaintext)),
  )
  return { iv, ciphertext: new Uint8Array(ciphertext) }
}

export async function decryptAesGcm(key: CryptoKey, payload: AesGcmPayload): Promise<string> {
  const plaintext = await getCrypto().subtle.decrypt(
    { name: "AES-GCM", iv: toBufferSource(payload.iv) },
    key,
    toBufferSource(payload.ciphertext),
  )
  return decoder.decode(plaintext)
}

export async function generateRsaOaepKeyPair(): Promise<CryptoKeyPair> {
  return getCrypto().subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    false,
    ["encrypt", "decrypt"],
  )
}

export async function encryptRsaOaep(publicKey: CryptoKey, plaintext: string): Promise<Uint8Array> {
  const data = encoder.encode(plaintext)
  if (data.byteLength > RSA_OAEP_MAX_BYTES) {
    throw new RangeError(`RSA-OAEP demonstration input must be ${RSA_OAEP_MAX_BYTES} bytes or fewer.`)
  }
  const ciphertext = await getCrypto().subtle.encrypt({ name: "RSA-OAEP" }, publicKey, toBufferSource(data))
  return new Uint8Array(ciphertext)
}

export async function decryptRsaOaep(privateKey: CryptoKey, ciphertext: Uint8Array): Promise<string> {
  const plaintext = await getCrypto().subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    toBufferSource(ciphertext),
  )
  return decoder.decode(plaintext)
}

export async function generateEcdsaKeyPair(): Promise<CryptoKeyPair> {
  return getCrypto().subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])
}

export async function signEcdsa(privateKey: CryptoKey, message: string): Promise<Uint8Array> {
  const signature = await getCrypto().subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    toBufferSource(encoder.encode(message)),
  )
  return new Uint8Array(signature)
}

export async function verifyEcdsa(
  publicKey: CryptoKey,
  message: string,
  signature: Uint8Array,
): Promise<boolean> {
  return getCrypto().subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    toBufferSource(signature),
    toBufferSource(encoder.encode(message)),
  )
}

export async function generateHmacKey(): Promise<CryptoKey> {
  return getCrypto().subtle.generateKey({ name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign", "verify"])
}

export async function signHmac(key: CryptoKey, message: string): Promise<Uint8Array> {
  const signature = await getCrypto().subtle.sign("HMAC", key, toBufferSource(encoder.encode(message)))
  return new Uint8Array(signature)
}

export async function verifyHmac(
  key: CryptoKey,
  message: string,
  signature: Uint8Array,
): Promise<boolean> {
  return getCrypto().subtle.verify(
    "HMAC",
    key,
    toBufferSource(signature),
    toBufferSource(encoder.encode(message)),
  )
}

export async function digestSha256(message: string): Promise<string> {
  const digest = await getCrypto().subtle.digest("SHA-256", toBufferSource(encoder.encode(message)))
  return bytesToHex(new Uint8Array(digest))
}

export async function derivePbkdf2AesKey(passphrase: string): Promise<{ key: CryptoKey; salt: Uint8Array }> {
  const cryptoApi = getCrypto()
  const salt = cryptoApi.getRandomValues(new Uint8Array(16))
  const material = await cryptoApi.subtle.importKey(
    "raw",
    toBufferSource(encoder.encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"],
  )
  const key = await cryptoApi.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: toBufferSource(salt),
      iterations: PBKDF2_SHA256_ITERATIONS,
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  )
  return { key, salt }
}
