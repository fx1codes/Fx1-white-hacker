/**
 * Client-only credential vault for the Android companion web app.
 *
 * The enrolled device credential is encrypted with AES-GCM under a
 * non-extractable CryptoKey held in the same origin's IndexedDB. This keeps the
 * token out of localStorage, cookies, URLs and logs, and makes the stored
 * ciphertext useless without the browser-held key. It is not Android Keystore:
 * a web app cannot reach hardware-backed keystores, so a native wrapper would
 * be required for that assurance.
 */

export type CompanionCredential = {
  deviceKey: string
  deviceToken: string
  deviceId: string
  name: string
  tokenExpiresAt: string
}

const DB_NAME = "fx1-white-hacker-companion"
const STORE_NAME = "vault"
const CREDENTIAL_ID = "device-credential"
const KEY_ID = "credential-key"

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
      name: typeof value.name === "string" ? value.name : "Android device",
      tokenExpiresAt: typeof value.tokenExpiresAt === "string" ? value.tokenExpiresAt : "",
    }
  } catch {
    return null
  }
}

export async function clearCompanionCredential(): Promise<void> {
  await withStore("readwrite", (store) => store.delete(CREDENTIAL_ID))
}
