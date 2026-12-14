"use client"

import { useState } from "react"
import { Fingerprint, KeyRound, LockKeyhole, ShieldCheck } from "lucide-react"
import {
  bytesToHex,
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
  type AesGcmPayload,
} from "@/lib/crypto-lab"

const SAMPLE = "FX1 synthetic cryptography test data."

type OperationStatus = { kind: "success" | "error"; message: string } | null

export function CryptographyLab() {
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState<OperationStatus>(null)
  const [aesKey, setAesKey] = useState<CryptoKey | null>(null)
  const [aesPayload, setAesPayload] = useState<AesGcmPayload | null>(null)
  const [aesResult, setAesResult] = useState<string | null>(null)
  const [rsaKeys, setRsaKeys] = useState<CryptoKeyPair | null>(null)
  const [rsaCiphertext, setRsaCiphertext] = useState<Uint8Array | null>(null)
  const [rsaResult, setRsaResult] = useState<string | null>(null)
  const [ecdsaKeys, setEcdsaKeys] = useState<CryptoKeyPair | null>(null)
  const [ecdsaSignature, setEcdsaSignature] = useState<Uint8Array | null>(null)
  const [ecdsaValid, setEcdsaValid] = useState<boolean | null>(null)
  const [hmacKey, setHmacKey] = useState<CryptoKey | null>(null)
  const [hmacSignature, setHmacSignature] = useState<Uint8Array | null>(null)
  const [hmacValid, setHmacValid] = useState<boolean | null>(null)
  const [hash, setHash] = useState<string | null>(null)
  const [derivedKeySalt, setDerivedKeySalt] = useState<string | null>(null)

  async function run(operation: () => Promise<string>) {
    if (busy) return
    setBusy(true)
    setStatus(null)
    try {
      setStatus({ kind: "success", message: await operation() })
    } catch {
      setStatus({
        kind: "error",
        message: "Operation failed. Check browser Web Crypto support and the selected algorithm limits.",
      })
    } finally {
      setBusy(false)
    }
  }

  const buttonClass =
    "min-h-10 rounded-lg border border-[#3156b4] bg-[#102659] px-3 py-2 text-xs font-medium text-white transition hover:bg-[#183777] disabled:cursor-not-allowed disabled:opacity-50"
  const cardClass = "rounded-2xl border border-white/10 bg-[#0a1630] p-5"

  return (
    <div className="space-y-6">
      <header className="rounded-2xl border border-[#3156b4]/50 bg-[#0b1d43] p-5">
        <div className="flex items-center gap-3">
          <Fingerprint className="size-6 text-[#8da9ff]" aria-hidden="true" />
          <div>
            <h2 className="text-lg font-semibold text-white">Local Cryptography Laboratory</h2>
            <p className="mt-1 text-xs text-slate-300">Browser-native Web Crypto; operations use fixed synthetic data only.</p>
          </div>
        </div>
        <p className="mt-4 rounded-lg border border-amber-400/20 bg-amber-400/5 p-3 text-xs leading-5 text-amber-100">
          Keys exist only in page memory and are non-exportable. No operation sends data to a server, AI provider, or MIND.
          This demo does not promise secure memory erasure. Do not enter passwords, seed phrases, private keys, or real sensitive data.
        </p>
        <div className="mt-3 rounded-lg bg-black/20 p-3 font-mono text-xs text-slate-300" aria-label="Fixed synthetic test input">
          {SAMPLE}
        </div>
        {status && (
          <p role="status" aria-live="polite" className={`mt-3 text-sm ${status.kind === "error" ? "text-rose-300" : "text-emerald-300"}`}>
            {status.message}
          </p>
        )}
      </header>

      <section className="grid gap-4 lg:grid-cols-2" aria-label="Cryptography demonstrations">
        <article className={cardClass}>
          <div className="flex items-center gap-2">
            <LockKeyhole className="size-4 text-[#8da9ff]" aria-hidden="true" />
            <h3 className="font-semibold text-white">AES-256-GCM</h3>
          </div>
          <p className="mt-2 text-xs leading-5 text-slate-400">Generates an ephemeral non-exportable key, encrypts the synthetic sample, then decrypts it locally.</p>
          <div className="mt-4 flex flex-wrap gap-2">
            <button type="button" className={buttonClass} disabled={busy} onClick={() => void run(async () => {
              const key = await generateAesGcmKey()
              const payload = await encryptAesGcm(key, SAMPLE)
              setAesKey(key)
              setAesPayload(payload)
              setAesResult(null)
              return "AES-GCM encryption complete with a fresh random IV."
            })}>Generate key and encrypt</button>
            <button type="button" className={buttonClass} disabled={busy || !aesKey || !aesPayload} onClick={() => void run(async () => {
              const plaintext = await decryptAesGcm(aesKey!, aesPayload!)
              setAesResult(plaintext)
              return plaintext === SAMPLE ? "AES-GCM decryption verified against the synthetic input." : "Decrypted text did not match."
            })}>Decrypt and verify</button>
          </div>
          {aesPayload && <p className="mt-3 break-all font-mono text-[10px] text-slate-500">Ciphertext: {bytesToHex(aesPayload.ciphertext)}</p>}
          {aesResult && <p className="mt-2 text-xs text-emerald-300">Decrypted: {aesResult}</p>}
        </article>

        <article className={cardClass}>
          <div className="flex items-center gap-2">
            <KeyRound className="size-4 text-[#8da9ff]" aria-hidden="true" />
            <h3 className="font-semibold text-white">RSA-OAEP / SHA-256</h3>
          </div>
          <p className="mt-2 text-xs leading-5 text-slate-400">Generates a 2048-bit ephemeral key pair. The private key remains non-exportable in this page.</p>
          <div className="mt-4 flex flex-wrap gap-2">
            <button type="button" className={buttonClass} disabled={busy} onClick={() => void run(async () => {
              const keys = await generateRsaOaepKeyPair()
              const ciphertext = await encryptRsaOaep(keys.publicKey, SAMPLE)
              setRsaKeys(keys)
              setRsaCiphertext(ciphertext)
              setRsaResult(null)
              return "RSA-OAEP encryption complete."
            })}>Generate keys and encrypt</button>
            <button type="button" className={buttonClass} disabled={busy || !rsaKeys || !rsaCiphertext} onClick={() => void run(async () => {
              const plaintext = await decryptRsaOaep(rsaKeys!.privateKey, rsaCiphertext!)
              setRsaResult(plaintext)
              return plaintext === SAMPLE ? "RSA-OAEP decryption verified against the synthetic input." : "Decrypted text did not match."
            })}>Decrypt and verify</button>
          </div>
          {rsaCiphertext && <p className="mt-3 break-all font-mono text-[10px] text-slate-500">Ciphertext: {bytesToHex(rsaCiphertext)}</p>}
          {rsaResult && <p className="mt-2 text-xs text-emerald-300">Decrypted: {rsaResult}</p>}
        </article>

        <article className={cardClass}>
          <div className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-[#8da9ff]" aria-hidden="true" />
            <h3 className="font-semibold text-white">ECDSA P-256 signatures</h3>
          </div>
          <p className="mt-2 text-xs leading-5 text-slate-400">Creates an ephemeral non-exportable key pair, signs the sample, and verifies its signature locally.</p>
          <div className="mt-4 flex flex-wrap gap-2">
            <button type="button" className={buttonClass} disabled={busy} onClick={() => void run(async () => {
              const keys = await generateEcdsaKeyPair()
              const signature = await signEcdsa(keys.privateKey, SAMPLE)
              setEcdsaKeys(keys)
              setEcdsaSignature(signature)
              setEcdsaValid(null)
              return "ECDSA signature created."
            })}>Generate keys and sign</button>
            <button type="button" className={buttonClass} disabled={busy || !ecdsaKeys || !ecdsaSignature} onClick={() => void run(async () => {
              const valid = await verifyEcdsa(ecdsaKeys!.publicKey, SAMPLE, ecdsaSignature!)
              setEcdsaValid(valid)
              return valid ? "ECDSA signature is valid." : "ECDSA signature is invalid."
            })}>Verify signature</button>
          </div>
          {ecdsaSignature && <p className="mt-3 break-all font-mono text-[10px] text-slate-500">Signature: {bytesToHex(ecdsaSignature)}</p>}
          {ecdsaValid !== null && <p className="mt-2 text-xs text-emerald-300">Verification: {ecdsaValid ? "valid" : "invalid"}</p>}
        </article>

        <article className={cardClass}>
          <div className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-[#8da9ff]" aria-hidden="true" />
            <h3 className="font-semibold text-white">HMAC-SHA-256</h3>
          </div>
          <p className="mt-2 text-xs leading-5 text-slate-400">Creates a non-exportable random key and verifies a message authentication code for the synthetic sample.</p>
          <div className="mt-4 flex flex-wrap gap-2">
            <button type="button" className={buttonClass} disabled={busy} onClick={() => void run(async () => {
              const key = await generateHmacKey()
              const signature = await signHmac(key, SAMPLE)
              setHmacKey(key)
              setHmacSignature(signature)
              setHmacValid(null)
              return "HMAC created with a fresh random key."
            })}>Generate key and HMAC</button>
            <button type="button" className={buttonClass} disabled={busy || !hmacKey || !hmacSignature} onClick={() => void run(async () => {
              const valid = await verifyHmac(hmacKey!, SAMPLE, hmacSignature!)
              setHmacValid(valid)
              return valid ? "HMAC verification succeeded." : "HMAC verification failed."
            })}>Verify HMAC</button>
          </div>
          {hmacSignature && <p className="mt-3 break-all font-mono text-[10px] text-slate-500">MAC: {bytesToHex(hmacSignature)}</p>}
          {hmacValid !== null && <p className="mt-2 text-xs text-emerald-300">Verification: {hmacValid ? "valid" : "invalid"}</p>}
        </article>

        <article className={cardClass}>
          <h3 className="font-semibold text-white">SHA-256 digest</h3>
          <p className="mt-2 text-xs leading-5 text-slate-400">Computes a browser-native SHA-256 digest of the fixed synthetic sample.</p>
          <button type="button" className={`${buttonClass} mt-4`} disabled={busy} onClick={() => void run(async () => {
            const result = await digestSha256(SAMPLE)
            setHash(result)
            return "SHA-256 digest computed."
          })}>Compute digest</button>
          {hash && <p className="mt-3 break-all font-mono text-xs text-emerald-300">{hash}</p>}
        </article>

        <article className={cardClass}>
          <h3 className="font-semibold text-white">PBKDF2-SHA-256 key derivation</h3>
          <p className="mt-2 text-xs leading-5 text-slate-400">Derives a non-exportable AES-256 key using a fresh 128-bit salt and 600,000 iterations.</p>
          <button type="button" className={`${buttonClass} mt-4`} disabled={busy} onClick={() => void run(async () => {
            const derived = await derivePbkdf2AesKey(SAMPLE)
            setDerivedKeySalt(bytesToHex(derived.salt))
            return "PBKDF2 key derived locally; key material is not exported."
          })}>Derive demonstration key</button>
          {derivedKeySalt && <p className="mt-3 break-all font-mono text-[10px] text-slate-500">Salt: {derivedKeySalt}</p>}
        </article>
      </section>

      <section className="grid gap-4 md:grid-cols-3" aria-label="Unavailable cryptography capabilities">
        {[
          ["SHA-3", "The browser Web Crypto API used here does not expose SHA-3."],
          ["TLS certificate inspection", "Browser JavaScript cannot inspect the peer certificate chain."],
          ["Post-quantum algorithms and key storage", "No compatible PQC provider or secure key store is configured."],
        ].map(([name, reason]) => (
          <article key={name} className={`${cardClass} opacity-75`}>
            <h3 className="text-sm font-semibold text-slate-200">{name}</h3>
            <p className="mt-2 text-xs leading-5 text-slate-400">{reason}</p>
            <button type="button" disabled title={reason} className={`${buttonClass} mt-3`}>Unavailable</button>
          </article>
        ))}
      </section>
    </div>
  )
}
