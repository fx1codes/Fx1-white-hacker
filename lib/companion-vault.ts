/**
 * Client-only credential vault for the WHITE HACKER device companion (Android
 * and iPhone).
 *
 * The enrolled device credential is encrypted with AES-GCM under a
 * non-extractable CryptoKey held in the same origin's IndexedDB. The device
 * identity key is a non-extractable ECDSA P-256 key generated on the phone; its
 * public half is registered at enrollment and every heartbeat is signed with it.
 * A platform-authenticator (WebAuthn) credential can additionally be registered
 * so Android Keystore / iOS Secure Enclave backs a device-bound credential
 * where the platform exposes one. Web pages cannot call the keystores directly,
 * so the companion detects and labels that support instead of assuming it.
 */

export type CompanionKeyStorage = "platform_authenticator" | "webcrypto_nonextractable" | "unknown"
export type CompanionPlatform = "android" | "ios" | "other"

export type CompanionCredential = {
  deviceKey: string
  deviceToken: string
  deviceId: string
  name: string
  tokenExpiresAt: string
  platform: CompanionPlatform
  keyStorage: CompanionKeyStorage
}

const DB_NAME = "fx1-white-hacker-companion"
const STORE_NAME = "vault"
const CREDENTIAL_ID = "device-credential"
const KEY_ID = "credential-key"
const SIGNING_KEY_ID = "device-signing-key"

type StoredRecord = { id: string; [key: string]: unknown }

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof window === "undefined" || typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB is unavailable."))
      return
    }
    const request = indexedDB.open(DB_NAME, 1)
    request.onupgradeneeded = () => {
      const database = request.result
      if (!database.objectStoreNames.contains(STORE_NAME)) database.createObjectStore(STORE_NAME, { keyPath: "id" })
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error("Vault could not be opened."))
  })
}

function withStore<T>(mode: IDBTransactionMode, operation: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return openDatabase().then((database) => new Promise<T>((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, mode)
    const request = operation(transaction.objectStore(STORE_NAME))
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error("Vault operation failed."))
    transaction.oncomplete = () => database.close()
    transaction.onerror = () => {
      database.close()
      reject(transaction.error ?? new Error("Vault transaction failed."))
    }
  }))
}

async function loadVaultKey(): Promise<CryptoKey> {
  const existing = await withStore<StoredRecord | undefined>("readonly", (store) => store.get(KEY_ID))
  if (existing && existing.key instanceof CryptoKey) return existing.key
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"])
  await withStore("readwrite", (store) => store.put({ id: KEY_ID, key }))
  return key
}

export async function saveCompanionCredential(credential: CompanionCredential): Promise<void> {
  if (!globalThis.crypto?.subtle) throw new Error("Secure credential storage is unavailable in this browser.")
  const key = await loadVaultKey()
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const plaintext = new TextEncoder().encode(JSON.stringify(credential))
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext)
  await withStore("readwrite", (store) => store.put({ id: CREDENTIAL_ID, iv, ciphertext }))
}

export async function loadCompanionCredential(): Promise<CompanionCredential | null> {
  if (!globalThis.crypto?.subtle) return null
  try {
    const keyRecord = await withStore<StoredRecord | undefined>("readonly", (store) => store.get(KEY_ID))
    const record = await withStore<StoredRecord | undefined>("readonly", (store) => store.get(CREDENTIAL_ID))
    if (!keyRecord || !(keyRecord.key instanceof CryptoKey) || !record) return null
    const iv = new Uint8Array(record.iv as Uint8Array)
    const ciphertext = record.ciphertext as ArrayBuffer
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, keyRecord.key, ciphertext)
    const parsed: unknown = JSON.parse(new TextDecoder().decode(plaintext))
    if (!parsed || typeof parsed !== "object") return null
    const value = parsed as Partial<CompanionCredential>
    if (typeof value.deviceKey !== "string" || typeof value.deviceToken !== "string" || typeof value.deviceId !== "string") return null
    return {
      deviceKey: value.deviceKey,
      deviceToken: value.deviceToken,
      deviceId: value.deviceId,
      name: typeof value.name === "string" ? value.name : "Companion device",
      tokenExpiresAt: typeof value.tokenExpiresAt === "string" ? value.tokenExpiresAt : "",
      platform: value.platform === "android" || value.platform === "ios" ? value.platform : "other",
      keyStorage: value.keyStorage === "platform_authenticator" || value.keyStorage === "webcrypto_nonextractable" ? value.keyStorage : "unknown",
    }
  } catch {
    return null
  }
}

export async function clearCompanionCredential(): Promise<void> {
  await withStore("readwrite", (store) => store.delete(CREDENTIAL_ID))
}

/* ---------------------------------------------------------- device identity key */

export type DeviceSigningKey = {
  /** SPKI DER of the P-256 public key, base64 (no PEM armour). */
  publicKeySpkiBase64: string
  /** IEEE P1363 ECDSA-SHA256 signature, base64url. */
  signMessage: (message: string) => Promise<string>
}

function toBase64(bytes: Uint8Array): string {
  let binary = ""
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "")
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("")
}

type StoredSigningKey = { id: string; privateKey: CryptoKey; publicKeySpkiBase64: string }

function signingKeyFrom(record: StoredSigningKey | undefined): DeviceSigningKey | null {
  if (!record || !(record.privateKey instanceof CryptoKey) || typeof record.publicKeySpkiBase64 !== "string") return null
  const privateKey = record.privateKey
  return {
    publicKeySpkiBase64: record.publicKeySpkiBase64,
    signMessage: async (message: string) => {
      const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, new TextEncoder().encode(message))
      return toBase64Url(new Uint8Array(signature))
    },
  }
}

/**
 * Returns the device's P-256 signing key, generating and persisting a
 * non-extractable private key on first use. Returns null when the browser
 * cannot hold a non-extractable key persistently, so the companion never
 * registers a key it cannot prove possession of on the next heartbeat.
 */
export async function loadOrCreateDeviceSigningKey(): Promise<DeviceSigningKey | null> {
  if (!globalThis.crypto?.subtle) return null
  try {
    const existing = await withStore<StoredRecord | undefined>("readonly", (store) => store.get(SIGNING_KEY_ID))
    const loaded = signingKeyFrom(existing as StoredSigningKey | undefined)
    if (loaded) return loaded

    // Generate extractable, export the public half, then re-import the private
    // half as non-extractable so it can never be read back as raw bytes.
    const generated = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
    if (!("privateKey" in generated)) return null
    const publicSpki = await crypto.subtle.exportKey("spki", generated.publicKey)
    const privatePkcs8 = await crypto.subtle.exportKey("pkcs8", generated.privateKey)
    const privateKey = await crypto.subtle.importKey("pkcs8", privatePkcs8, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"])
    const record: StoredSigningKey = {
      id: SIGNING_KEY_ID,
      privateKey,
      publicKeySpkiBase64: toBase64(new Uint8Array(publicSpki)),
    }
    await withStore("readwrite", (store) => store.put(record))
    const roundTrip = await withStore<StoredRecord | undefined>("readonly", (store) => store.get(SIGNING_KEY_ID))
    return signingKeyFrom(roundTrip as StoredSigningKey | undefined)
  } catch {
    return null
  }
}

export function spkiBase64ToPem(spkiBase64: string): string {
  const lines = spkiBase64.match(/.{1,64}/g)?.join("\n") ?? spkiBase64
  return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----`
}
