import test from "node:test"
import assert from "node:assert/strict"
import { randomUUID } from "node:crypto"
import {
  DEVICE_SESSION_MAX_SECONDS,
  DEVICE_SESSION_TTL_SECONDS,
  deviceSessionExpiry,
  deviceTokenMatches,
  generateDeviceToken,
  hashDeviceToken,
  validateCapabilities,
  validateDeviceActionInput,
  validateDeviceActionResponse,
  validateHeartbeatInput,
  validateVoiceTranscript,
} from "../lib/device-contract.ts"

test("device session credentials are random, prefixed and verified against a stored hash", () => {
  const token = generateDeviceToken()
  assert.match(token, /^whd_[A-Za-z0-9_-]{43}$/)
  assert.notEqual(token, generateDeviceToken())
  const hash = hashDeviceToken(token)
  assert.match(hash, /^[0-9a-f]{64}$/)
  assert.equal(deviceTokenMatches(token, hash), true)
  assert.equal(deviceTokenMatches(`${token}x`, hash), false)
  assert.equal(deviceTokenMatches("short", hash), false)
  assert.equal(deviceTokenMatches(token, "not-hex"), false)
  assert.equal(deviceTokenMatches(token, null), false)
})

test("device session expiry slides on heartbeat but is capped at 30 days", () => {
  const issued = 1_800_000_000_000
  const first = Date.parse(deviceSessionExpiry(issued, issued))
  assert.equal(first, issued + DEVICE_SESSION_TTL_SECONDS * 1000)

  const later = issued + 10 * 24 * 60 * 60 * 1000
  const slid = Date.parse(deviceSessionExpiry(issued, later))
  assert.equal(slid, later + DEVICE_SESSION_TTL_SECONDS * 1000)

  const nearCap = issued + DEVICE_SESSION_MAX_SECONDS * 1000 - 60_000
  assert.equal(Date.parse(deviceSessionExpiry(issued, nearCap)), issued + DEVICE_SESSION_MAX_SECONDS * 1000)

  const pastCap = issued + DEVICE_SESSION_MAX_SECONDS * 1000 + 5_000
  assert.equal(Date.parse(deviceSessionExpiry(issued, pastCap)), issued + DEVICE_SESSION_MAX_SECONDS * 1000)
})

test("capability reports accept only the supported boolean keys", () => {
  assert.deepEqual(validateCapabilities({ voiceInput: true, cameraInput: false }), { ok: true, value: { voiceInput: true, cameraInput: false } })
  assert.deepEqual(validateCapabilities({ hardwareBackedKeys: true, installedApp: true }), { ok: true, value: { hardwareBackedKeys: true, installedApp: true } })
  assert.deepEqual(validateCapabilities(undefined), { ok: true, value: {} })
  assert.equal(validateCapabilities({ rootShell: true }).ok, false)
  assert.equal(validateCapabilities({ voiceInput: "yes" }).ok, false)
  assert.equal(validateCapabilities(["voiceInput"]).ok, false)
})

test("heartbeat payloads are validated before any device lookup", () => {
  const valid = validateHeartbeatInput({ appVersion: "1.0.0", osVersion: "Android 13", network: "wifi", capabilities: { voiceInput: true, cameraInput: true } })
  assert.equal(valid.ok, true)
  if (valid.ok) {
    assert.equal(valid.value.pushToken, null)
    assert.equal(valid.value.capabilities.cameraInput, true)
  }
  const withPush = validateHeartbeatInput({ appVersion: "1.0.0", pushToken: "fcm-token_1234567890abcdef" })
  assert.equal(withPush.ok, true)
  if (withPush.ok) assert.equal(withPush.value.pushToken, "fcm-token_1234567890abcdef")
  assert.equal(validateHeartbeatInput({ appVersion: "" }).ok, false)
  assert.equal(validateHeartbeatInput({ appVersion: "../v1" }).ok, false)
  assert.equal(validateHeartbeatInput({ appVersion: "1.0.0", network: "satellite" }).ok, false)
  assert.equal(validateHeartbeatInput({ appVersion: "1.0.0", pushToken: "short" }).ok, false)
  assert.equal(validateHeartbeatInput({ appVersion: "1.0.0", capabilities: { cameraInput: "on" } }).ok, false)
  assert.equal(validateHeartbeatInput(null).ok, false)
})

test("owner-approved device actions require confirmation and bounded input", () => {
  assert.equal(validateDeviceActionInput({ type: "ping" }).ok, false)
  assert.equal(validateDeviceActionInput({ type: "ping", confirmed: true }).ok, true)
  assert.equal(validateDeviceActionInput({ type: "ping", confirmed: "yes" }).ok, false)
  assert.equal(validateDeviceActionInput({ type: "shell", confirmed: true }).ok, false)
  assert.equal(validateDeviceActionInput({ type: "notify", confirmed: true, message: "" }).ok, false)
  assert.equal(validateDeviceActionInput({ type: "notify", confirmed: true, message: "x".repeat(201) }).ok, false)
  assert.equal(validateDeviceActionInput({ type: "notify", confirmed: true, message: "line\nbreak" }).ok, false)
  const notify = validateDeviceActionInput({ type: "notify", confirmed: true, message: "  Check in  " })
  assert.equal(notify.ok, true)
  if (notify.ok) assert.equal(notify.value.message, "Check in")
  assert.equal(validateDeviceActionInput({ type: "permission_report", confirmed: true }).ok, true)
})

test("device action responses must answer a valid action and bounded result", () => {
  const actionId = randomUUID()
  const accepted = validateDeviceActionResponse({ actionId, decision: "accept" }, { acknowledged: true })
  assert.equal(accepted.ok, true)
  const declined = validateDeviceActionResponse({ actionId, decision: "decline" }, { acknowledged: true })
  assert.equal(declined.ok, true)
  if (declined.ok) assert.equal(declined.value.result, null)
  assert.equal(validateDeviceActionResponse({ actionId, decision: "maybe" }, null).ok, false)
  assert.equal(validateDeviceActionResponse({ actionId: "not-a-uuid", decision: "accept" }, {}).ok, false)
  assert.equal(validateDeviceActionResponse({ actionId, decision: "accept" }, "text").ok, false)
  assert.equal(validateDeviceActionResponse({ actionId, decision: "accept" }, { blob: "x".repeat(3_000) }).ok, false)
  assert.equal(validateDeviceActionResponse(null, null).ok, false)
})

test("voice transcripts are bounded printable text", () => {
  assert.equal(validateVoiceTranscript({ transcript: "open the dashboard" }).ok, true)
  assert.equal(validateVoiceTranscript({ transcript: "   " }).ok, false)
  assert.equal(validateVoiceTranscript({ transcript: "x".repeat(2_001) }).ok, false)
  assert.equal(validateVoiceTranscript({ transcript: "bad\u0000text" }).ok, false)
  assert.equal(validateVoiceTranscript({ transcript: "line\nbreak" }).ok, true)
  assert.equal(validateVoiceTranscript(null).ok, false)
})
