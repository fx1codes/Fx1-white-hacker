import test from "node:test"
import assert from "node:assert/strict"
import {
  OWNER_PRIVILEGES,
  OWNER_PROOF_CHAIN,
  PRINCIPAL_CLASSIFICATIONS,
  describeDevicePrincipal,
  describePrincipalClassifications,
  recognizeOwner,
} from "../lib/owner-identity.ts"

const OWNER_EMAIL = "owner@white-hacker.example.test"
const ACCOUNT_ID = `fx1_${"a".repeat(64)}`
const NOW = Date.parse("2026-12-25T10:00:00.000Z")
const REFERENCE = "0123456789abcdef01234567"
const ENV = { FX1_ADMIN_EMAIL: OWNER_EMAIL, FX1_ACCOUNT_ID: ACCOUNT_ID }

function session(overrides: Record<string, unknown> = {}) {
  return {
    email: OWNER_EMAIL,
    reference: REFERENCE,
    expiresAt: Math.floor(NOW / 1000) + 3600,
    deviceId: null,
    ...overrides,
  }
}

test("the configured owner with a verified session is recognised as primary administrator", () => {
  const recognition = recognizeOwner({ session: session(), now: NOW, env: ENV })
  assert.equal(recognition.recognized, true)
  assert.equal(recognition.state, "recognized")
  assert.equal(recognition.principalKind, "owner")
  assert.equal(recognition.role, "owner")
  assert.equal(recognition.administrator, true)
  assert.equal(recognition.primaryAdministrator, true)
  assert.equal(recognition.ownerEmail, OWNER_EMAIL)
  assert.equal(recognition.accountId, ACCOUNT_ID)
  assert.equal(recognition.accountSource, "configured")
  assert.equal(recognition.session?.reference, REFERENCE)
  assert.equal(recognition.session?.rememberedDevice, false)
  assert.deepEqual(recognition.privileges, [...OWNER_PRIVILEGES])
  assert.deepEqual(recognition.proof, [...OWNER_PROOF_CHAIN])
  assert.ok(recognition.privileges.includes("owner:device:authorize"))
  assert.ok(recognition.proof.some((line) => /password/i.test(line)))
  assert.ok(recognition.proof.some((line) => /signed session/i.test(line)))

  const remembered = recognizeOwner({ session: session({ deviceId: "11111111-1111-4111-8111-111111111111" }), now: NOW, env: ENV })
  assert.equal(remembered.session?.rememberedDevice, true)
})

test("email alone never establishes owner authority", () => {
  // A different authenticated email is not the owner, even if it looks plausible or claims admin fields.
  const impostor = recognizeOwner({
    session: session({ email: "attacker@white-hacker.example.test", role: "admin", administrator: true, primaryAdministrator: true }),
    now: NOW,
    env: ENV,
  })
  assert.equal(impostor.recognized, false)
  assert.equal(impostor.state, "not_owner")
  assert.equal(impostor.administrator, false)
  assert.equal(impostor.primaryAdministrator, false)
  assert.deepEqual(impostor.privileges, [])
  assert.equal(impostor.session, null)

  // No session, expired session and missing configuration all fail closed.
  assert.equal(recognizeOwner({ session: null, now: NOW, env: ENV }).state, "not_authenticated")
  assert.equal(recognizeOwner({ session: session({ expiresAt: Math.floor(NOW / 1000) - 1 }), now: NOW, env: ENV }).state, "session_expired")
  const unconfigured = recognizeOwner({ session: session(), now: NOW, env: {} })
  assert.equal(unconfigured.recognized, false)
  assert.equal(unconfigured.state, "unconfigured")
  assert.deepEqual(unconfigured.privileges, [])
})

test("derived account identity matches the FX1 account derivation when no pinned ID is configured", () => {
  const recognition = recognizeOwner({ session: session(), now: NOW, env: { FX1_ADMIN_EMAIL: OWNER_EMAIL } })
  assert.equal(recognition.recognized, true)
  assert.equal(recognition.accountSource, "derived")
  assert.match(recognition.accountId ?? "", /^fx1_[a-f0-9]{64}$/)
  assert.notEqual(recognition.accountId, ACCOUNT_ID)
})

test("owner, administrator, user, guest and device identities stay separate", () => {
  assert.equal(PRINCIPAL_CLASSIFICATIONS.owner.ownerAccess, true)
  assert.equal(PRINCIPAL_CLASSIFICATIONS.owner.primaryAdministrator, true)
  assert.equal(PRINCIPAL_CLASSIFICATIONS.administrator.primaryAdministrator, false)
  for (const kind of ["user", "guest", "device"] as const) {
    assert.equal(PRINCIPAL_CLASSIFICATIONS[kind].ownerAccess, false, `${kind} must not have owner access`)
    assert.equal(PRINCIPAL_CLASSIFICATIONS[kind].administrator, false, `${kind} must not be an administrator`)
  }
  assert.equal(describePrincipalClassifications().length, 5)

  const authorized = describeDevicePrincipal({
    id: "22222222-2222-4222-8222-222222222222",
    ownerEmail: OWNER_EMAIL,
    status: "authorized",
    permissionProfile: "standard",
  })
  assert.equal(authorized.kind, "device")
  assert.equal(authorized.ownerAccess, false)
  assert.equal(authorized.administrator, false)
  assert.deepEqual(authorized.scopes, ["device:status", "device:diagnostics"])

  const revoked = describeDevicePrincipal({
    id: "22222222-2222-4222-8222-222222222222",
    ownerEmail: OWNER_EMAIL,
    status: "revoked",
    permissionProfile: "standard",
  })
  assert.deepEqual(revoked.scopes, [])
})
