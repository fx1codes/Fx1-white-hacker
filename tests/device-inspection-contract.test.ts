import test from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto"
import {
  deviceHeartbeatMessage,
  familyForDevice,
  validateDeviceHeartbeatProof,
  validateDevicePublicKey,
  validateEnrollmentMetadata,
  validateHeartbeatInput,
  validateInspectionReport,
  validateKeyStorage,
  validatePlatformCredentialId,
} from "../lib/device-contract.ts"

function sampleInspection(overrides: Record<string, unknown> = {}) {
  return {
    platform: "android",
    model: "itel A60s",
    manufacturer: "itel",
    osVersion: "Android 13",
    browser: "Chrome 140",
    userAgent: "Mozilla/5.0 (Linux; Android 13; itel A60s) AppleWebKit/537.36 Chrome/140.0.0.0 Mobile Safari/537.36",
    standalone: false,
    secureContext: true,
    storage: { quotaMb: 2048, usageMb: 12, availableMb: 2036, persisted: false },
    memory: { deviceMemoryGb: 4, hardwareConcurrency: 8 },
    display: { widthPx: 720, heightPx: 1600, pixelRatio: 2, colorDepth: 24, touchPoints: 5 },
    network: { type: "wifi", effectiveType: "4g", downlinkMbps: 10.5, rttMs: 50, saveData: false, online: true },
    permissions: { microphone: "prompt", camera: "prompt", notifications: "granted", geolocation: "prompt" },
    apis: { getUserMedia: true, speechRecognition: true, notification: true, platformAuthenticator: true, indexedDb: true, webCrypto: true },
    devices: { cameras: 2, microphones: 1 },
    platformAuthenticatorAvailable: true,
    ...overrides,
  }
}

test("inspection reports are accepted only for the declared physical-device shape", () => {
  const accepted = validateInspectionReport(sampleInspection())
  assert.equal(accepted.ok, true)
  if (accepted.ok && accepted.value) {
    assert.equal(accepted.value.model, "itel A60s")
    assert.equal(accepted.value.storage?.availableMb, 2036)
    assert.equal(accepted.value.platformAuthenticatorAvailable, true)
  }
  assert.deepEqual(validateInspectionReport(undefined), { ok: true, value: null })
  assert.equal(validateInspectionReport(sampleInspection({ platform: "windows" })).ok, false)
  assert.equal(validateInspectionReport(sampleInspection({ apis: { rootShell: true } })).ok, false)
  assert.equal(validateInspectionReport(sampleInspection({ permissions: { microphone: "prompt" } })).ok, false)
  assert.equal(validateInspectionReport(sampleInspection({ permissions: { microphone: "maybe", camera: "prompt", notifications: "prompt", geolocation: "prompt" } })).ok, false)
  assert.equal(validateInspectionReport(sampleInspection({ platformAuthenticatorAvailable: "yes" })).ok, false)
  assert.equal(validateInspectionReport(sampleInspection({ storage: { quotaMb: -1, usageMb: 0, availableMb: 0, persisted: null } })).ok, false)
  assert.equal(validateInspectionReport(sampleInspection({ model: "x".repeat(81) })).ok, false)
  assert.equal(validateInspectionReport(sampleInspection({ userAgent: "bad\u0000agent" })).ok, false)
  assert.equal(validateInspectionReport("report").ok, false)
})

test("iOS inspection reports carry the Apple platform family", () => {
  const ios = validateInspectionReport(sampleInspection({
    platform: "ios",
    model: "iPhone",
    manufacturer: "Apple",
    osVersion: "iOS 18.1",
    standalone: true,
  }))
  assert.equal(ios.ok, true)
  if (ios.ok && ios.value) {
    assert.equal(ios.value.platform, "ios")
    assert.equal(ios.value.standalone, true)
  }
})

test("device platform family maps registration records to physical OS families", () => {
  assert.equal(familyForDevice("android", "Android smartphone"), "android")
  assert.equal(familyForDevice("android", "Android tablet"), "android")
  assert.equal(familyForDevice("apple", "iPhone"), "ios")
  assert.equal(familyForDevice("apple", "iPad"), "ios")
  assert.equal(familyForDevice("apple", "macOS (planned)"), "other")
  assert.equal(familyForDevice("windows", "Windows 11"), "other")
  assert.equal(familyForDevice("linux", "Kali Linux"), "other")
})

test("key storage types and platform credential ids are validated", () => {
  assert.deepEqual(validateKeyStorage(undefined), { ok: true, value: "unknown" })
  assert.deepEqual(validateKeyStorage("platform_authenticator"), { ok: true, value: "platform_authenticator" })
  assert.equal(validateKeyStorage("hardware_secret_vault").ok, false)
  assert.equal(validatePlatformCredentialId("short").ok, false)
  assert.equal(validatePlatformCredentialId("A".repeat(16)).ok, true)
  assert.equal(validatePlatformCredentialId(undefined).ok, true)
  assert.equal(validatePlatformCredentialId("<script>alert(1)</script>").ok, false)
})

test("enrollment metadata requires a credential id for platform-authenticator keys", () => {
  const valid = validateEnrollmentMetadata({
    inspection: sampleInspection(),
    keyStorage: "platform_authenticator",
    platformCredentialId: "AQIDBAUGBwgJCgsMDQ4PEA",
  })
  assert.equal(valid.ok, true)
  const missingId = validateEnrollmentMetadata({ inspection: sampleInspection(), keyStorage: "platform_authenticator" })
  assert.equal(missingId.ok, false)
  const badInspection = validateEnrollmentMetadata({ inspection: sampleInspection({ platform: "windows" }), keyStorage: "webcrypto_nonextractable" })
  assert.equal(badInspection.ok, false)
  assert.equal(validateEnrollmentMetadata({}).ok, true)
})

test("public keys accept Ed25519 and P-256 but reject other algorithms", () => {
  const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ type: "spki", format: "pem" }).toString()
  const ed = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }).toString()
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }).toString()
  const ec384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey.export({ type: "spki", format: "pem" }).toString()
  assert.equal(validateDevicePublicKey(ec).ok, true)
  assert.equal(validateDevicePublicKey(ed).ok, true)
  assert.equal(validateDevicePublicKey(rsa).ok, false)
  assert.equal(validateDevicePublicKey(ec384).ok, false)
})

test("signed heartbeat proofs verify P-256 bodies and reject tampering, replays and wrong devices", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString()
  const deviceKey = randomUUID()
  const body = JSON.stringify({ appVersion: "1.0.0" })
  const bodySha256 = createHash("sha256").update(body, "utf8").digest("hex")
  const timestamp = String(Date.now())
  const message = deviceHeartbeatMessage(deviceKey, timestamp, bodySha256)
  const signature = sign("sha256", Buffer.from(message, "utf8"), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")

  assert.equal(validateDeviceHeartbeatProof(pem, deviceKey, { signature, timestamp, bodySha256 }), true)

  const tamperedBody = createHash("sha256").update(`${body} `, "utf8").digest("hex")
  assert.equal(validateDeviceHeartbeatProof(pem, deviceKey, { signature, timestamp, bodySha256: tamperedBody }), false)
  assert.equal(validateDeviceHeartbeatProof(pem, randomUUID(), { signature, timestamp, bodySha256 }), false)
  assert.equal(validateDeviceHeartbeatProof(pem, deviceKey, { signature, timestamp: String(Date.now() - 6 * 60 * 1000), bodySha256 }), false)
  assert.equal(validateDeviceHeartbeatProof(pem, deviceKey, { signature: null, timestamp, bodySha256 }), false)

  const other = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ type: "spki", format: "pem" }).toString()
  assert.equal(validateDeviceHeartbeatProof(other, deviceKey, { signature, timestamp, bodySha256 }), false)
})

test("signed heartbeat proofs also verify Ed25519 devices", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519")
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString()
  const deviceKey = randomUUID()
  const bodySha256 = "a".repeat(64)
  const timestamp = String(Date.now())
  const signature = sign(null, Buffer.from(deviceHeartbeatMessage(deviceKey, timestamp, bodySha256), "utf8"), privateKey).toString("base64url")
  assert.equal(validateDeviceHeartbeatProof(pem, deviceKey, { signature, timestamp, bodySha256 }), true)
  assert.equal(validateDeviceHeartbeatProof(pem, deviceKey, { signature, timestamp, bodySha256: "b".repeat(64) }), false)
})

test("heartbeat payloads carry a validated inspection report", () => {
  const accepted = validateHeartbeatInput({
    appVersion: "1.0.0",
    osVersion: "Android 13",
    network: "wifi",
    capabilities: { hardwareBackedKeys: true, installedApp: false },
    inspection: sampleInspection(),
  })
  assert.equal(accepted.ok, true)
  if (accepted.ok) {
    assert.equal(accepted.value.inspection?.platform, "android")
    assert.equal(accepted.value.capabilities.hardwareBackedKeys, true)
  }
  const rejected = validateHeartbeatInput({ appVersion: "1.0.0", inspection: sampleInspection({ apis: { rootShell: true } }) })
  assert.equal(rejected.ok, false)
  const withoutInspection = validateHeartbeatInput({ appVersion: "1.0.0" })
  assert.equal(withoutInspection.ok, true)
  if (withoutInspection.ok) assert.equal(withoutInspection.value.inspection, null)
})
