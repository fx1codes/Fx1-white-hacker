import test from "node:test"
import assert from "node:assert/strict"
import {
  executeCommandCentreCommand,
  type CommandCentreAuditEvent,
  type CommandCentreHeartGate,
  type ExecuteCommandCentreCommandDeps,
} from "../lib/shadowcore-command-centre-executor.ts"
import type { CommandCentreCommandResult } from "../lib/shadowcore-command-centre.ts"
import type { OwnerSessionContext } from "../lib/owner-session-assertion.ts"
import type { DeviceRecord } from "../lib/workstation-store.ts"

const OWNER_EMAIL = "owner@white-hacker.example.test"
const TARGET_DEVICE_ID = "44444444-4444-4444-8444-444444444444"
const COMMAND_ID = "11111111-1111-4111-8111-111111111111"
const SESSION_REFERENCE = "b".repeat(24)
const ACCOUNT_ID = `fx1_${"c".repeat(64)}`
const FX1_DEVICE_ID = "55555555-5555-4555-8555-555555555555"

const OWNER_SESSION: OwnerSessionContext = {
  sessionReference: SESSION_REFERENCE,
  accountId: ACCOUNT_ID,
  deviceId: FX1_DEVICE_ID,
}

const AUTHORIZED_DEVICE = {
  id: TARGET_DEVICE_ID,
  ownerEmail: OWNER_EMAIL,
  status: "authorized",
  revokedAt: null,
} as unknown as DeviceRecord
const REVOKED_DEVICE = {
  id: TARGET_DEVICE_ID,
  ownerEmail: OWNER_EMAIL,
  status: "revoked",
  revokedAt: "2026-12-26T09:00:00.000Z",
} as unknown as DeviceRecord
const PAIRED_DEVICE = {
  id: TARGET_DEVICE_ID,
  ownerEmail: OWNER_EMAIL,
  status: "paired",
  revokedAt: null,
} as unknown as DeviceRecord
const OTHER_OWNER_DEVICE = {
  id: TARGET_DEVICE_ID,
  ownerEmail: "someone-else@white-hacker.example.test",
  status: "authorized",
  revokedAt: null,
} as unknown as DeviceRecord

const ACCEPTED: CommandCentreCommandResult = {
  state: "accepted",
  version: "FX1-COMMAND-CENTRE-V1",
  commandId: COMMAND_ID,
  command: "verify-device",
  outcome: "verified",
  verified: true,
  reason: "Workstation matches the active owner grant.",
  checkedAt: "2026-12-26T10:05:00.000Z",
  verification: {
    shadowcoreHeartAuthorization: "authorized",
    deploymentCredentialVerification: "verified",
    targetDeviceVerification: "verified",
    physicalConnectivity: "not_verified",
  },
}

const TARGET_REJECTED: CommandCentreCommandResult = {
  state: "target_rejected",
  version: "FX1-COMMAND-CENTRE-V1",
  commandId: COMMAND_ID,
  command: "verify-device",
  outcome: "rejected",
  verified: false,
  reason: "Target not authorized.",
  checkedAt: "2026-12-26T10:05:00.000Z",
}

type Harness = {
  deps: ExecuteCommandCentreCommandDeps
  audits: CommandCentreAuditEvent[]
  sent: Array<{ command: string; commandId: string; targetDeviceId: string; ownerSession: OwnerSessionContext }>
  heartCalls: () => number
}

function harness(overrides: Partial<ExecuteCommandCentreCommandDeps> = {}): Harness {
  const audits: CommandCentreAuditEvent[] = []
  const sent: Harness["sent"] = []
  let heartCalls = 0
  const deps: ExecuteCommandCentreCommandDeps = {
    ownerEmail: OWNER_EMAIL,
    command: "verify-device",
    commandId: COMMAND_ID,
    targetDeviceId: TARGET_DEVICE_ID,
    resolveDevice: async () => AUTHORIZED_DEVICE,
    verifyHeart: async () => {
      heartCalls += 1
      return { ok: true, ownerSession: OWNER_SESSION }
    },
    sendCommand: async (input) => {
      sent.push(input)
      return ACCEPTED
    },
    isSessionStillAuthorized: async () => true,
    recordAudit: async (event) => { audits.push(event) },
    ...overrides,
  }
  return { deps, audits, sent, heartCalls: () => heartCalls }
}

test("accepted command separates registry, HEART, deployment credential, target binding and physical connectivity facts", async () => {
  const { deps, audits, sent } = harness()
  const result = await executeCommandCentreCommand(deps)
  assert.equal(result.status, 200)
  assert.equal(result.body.ok, true)
  assert.equal(result.body.state, "accepted")
  assert.equal(result.body.command, "verify-device")
  assert.equal(result.body.commandId, COMMAND_ID)
  assert.equal(result.body.outcome, "verified")
  assert.equal(result.body.verified, true)
  assert.deepEqual(result.body.verification, {
    ownerAuthorizedRegistryRecord: true,
    shadowcoreHeartAuthorization: "authorized",
    deploymentCredentialVerification: "verified",
    targetDeviceVerification: "verified",
    physicalConnectivity: "not_verified",
    physicalConnectivityNote: (result.body.verification as { physicalConnectivityNote: string }).physicalConnectivityNote,
  })
  const verification = result.body.verification as Record<string, unknown>
  assert.equal(typeof verification.physicalConnectivityNote, "string")
  assert.match(String(verification.physicalConnectivityNote), /connectivity/i)

  // Intent audit precedes the signed command; result audit is the accepted outcome.
  assert.deepEqual(audits.map((audit) => audit.outcome), ["intent", "verified"])
  assert.equal(sent.length, 1)
  assert.equal(sent[0].commandId, COMMAND_ID, "the SHADOWCORE commandId is the same UUID used for local audit correlation")
  assert.equal(sent[0].targetDeviceId, TARGET_DEVICE_ID)
  assert.deepEqual(sent[0].ownerSession, OWNER_SESSION)

  const serialized = JSON.stringify({ body: result.body, audits })
  assert.equal(serialized.includes("deviceToken"), false)
  assert.equal(serialized.includes("OWNER-SESSION-V1"), false)
  assert.equal(serialized.includes("BEGIN PRIVATE KEY"), false)
})

test("an intent audit failure blocks the upstream command and returns 503", async () => {
  const { deps, audits, sent } = harness({
    recordAudit: async () => { throw new Error("postgres://user:secret@db.internal connection refused") },
  })
  const result = await executeCommandCentreCommand(deps)
  assert.equal(result.status, 503)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.state, "audit_unavailable")
  assert.equal(result.body.verified, undefined)
  assert.equal(sent.length, 0, "no SHADOWCORE command may be sent when the intent audit failed")
  assert.equal(audits.length, 0)
  const serialized = JSON.stringify(result.body)
  assert.equal(serialized.includes("postgres"), false)
  assert.equal(serialized.includes("secret"), false)
  assert.equal(serialized.includes("db.internal"), false)
})

test("a result audit failure after upstream verification never returns accepted", async () => {
  let calls = 0
  const { deps, sent } = harness({
    recordAudit: async () => {
      calls += 1
      if (calls === 2) throw new Error("audit table unavailable")
    },
  })
  const result = await executeCommandCentreCommand(deps)
  assert.equal(sent.length, 1, "the upstream command was sent")
  assert.equal(result.status, 503)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.state, "audit_unavailable")
  assert.equal(result.body.verified, undefined)
  assert.equal(result.body.verification, undefined)
  assert.equal(calls, 2)
  const serialized = JSON.stringify(result.body)
  assert.equal(serialized.includes("audit table unavailable"), false)
})

test("a post-command session change returns 409 and discards the result", async () => {
  const { deps, audits, sent } = harness({ isSessionStillAuthorized: async () => false })
  const result = await executeCommandCentreCommand(deps)
  assert.equal(sent.length, 1)
  assert.equal(result.status, 409)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.reason, "session_changed")
  assert.equal(result.body.verified, undefined)
  assert.deepEqual(audits.map((audit) => audit.outcome), ["intent", "recheck_failed"])
})

test("a post-command device revocation or cross-account move returns 409 and discards the result", async () => {
  let lookups = 0
  const revoked = harness({
    resolveDevice: async () => {
      lookups += 1
      return lookups === 1 ? AUTHORIZED_DEVICE : REVOKED_DEVICE
    },
  })
  const revokedResult = await executeCommandCentreCommand(revoked.deps)
  assert.equal(revokedResult.status, 409)
  assert.equal(revokedResult.body.reason, "device_revoked")
  assert.equal(revokedResult.body.verified, undefined)
  assert.deepEqual(revoked.audits.map((audit) => audit.outcome), ["intent", "recheck_failed"])

  let otherLookups = 0
  const moved = harness({
    resolveDevice: async () => {
      otherLookups += 1
      return otherLookups === 1 ? AUTHORIZED_DEVICE : OTHER_OWNER_DEVICE
    },
  })
  const movedResult = await executeCommandCentreCommand(moved.deps)
  assert.equal(movedResult.status, 409)
  assert.equal(movedResult.body.reason, "cross_account")
  assert.equal(movedResult.body.verified, undefined)
})

test("a post-command registry failure fails closed as 409", async () => {
  let lookups = 0
  const { deps, sent } = harness({
    resolveDevice: async () => {
      lookups += 1
      if (lookups === 1) return AUTHORIZED_DEVICE
      throw new Error("database unavailable")
    },
  })
  const result = await executeCommandCentreCommand(deps)
  assert.equal(sent.length, 1)
  assert.equal(result.status, 409)
  assert.equal(result.body.reason, "device_not_found")
  assert.equal(result.body.verified, undefined)
})

test("cross-account, revoked and unauthorized targets are denied before HEART or the command", async () => {
  const cases: Array<[DeviceRecord | null, number, string | undefined]> = [
    [OTHER_OWNER_DEVICE, 403, "cross_account"],
    [REVOKED_DEVICE, 403, "device_revoked"],
    [PAIRED_DEVICE, 403, "device_not_authorized"],
    [null, 404, undefined],
  ]
  for (const [device, status, code] of cases) {
    const { deps, sent, heartCalls } = harness({ resolveDevice: async () => device })
    const result = await executeCommandCentreCommand(deps)
    assert.equal(result.status, status)
    if (code) assert.equal(result.body.code, code)
    assert.equal(sent.length, 0)
    assert.equal(heartCalls(), 0)
  }
})

test("a device registry failure fails closed with 503 before any audit", async () => {
  const { deps, sent, audits } = harness({
    resolveDevice: async () => { throw new Error("database unavailable") },
  })
  const result = await executeCommandCentreCommand(deps)
  assert.equal(result.status, 503)
  assert.match(String(result.body.error), /Device registry is temporarily unavailable/)
  assert.equal(sent.length, 0)
  assert.equal(audits.length, 0)
})

test("HEART denial stops the command and is audited without an intent record", async () => {
  const gate: CommandCentreHeartGate = {
    ok: false,
    status: 403,
    state: "permission_denied",
    error: "SHADOWCORE HEART denied the required owner permission.",
  }
  const { deps, audits, sent } = harness({ verifyHeart: async () => gate })
  const result = await executeCommandCentreCommand(deps)
  assert.equal(result.status, 403)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.heart, "permission_denied")
  assert.equal(sent.length, 0)
  assert.deepEqual(audits.map((audit) => audit.outcome), ["heart_failed:permission_denied"])
})

test("a SHADOWCORE target rejection returns 403 and is never reported as accepted", async () => {
  let received: Parameters<ExecuteCommandCentreCommandDeps["sendCommand"]>[0] | undefined
  const { deps, audits } = harness({
    sendCommand: async (input) => {
      received = input
      return TARGET_REJECTED
    },
  })
  const result = await executeCommandCentreCommand(deps)
  assert.ok(received)
  assert.equal(received?.targetDeviceId, TARGET_DEVICE_ID)
  assert.equal(received?.commandId, COMMAND_ID)
  assert.equal(result.status, 403)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.state, "target_rejected")
  assert.equal(result.body.verified, undefined)
  assert.equal(result.body.verification, undefined)
  assert.equal(result.body.commandId, COMMAND_ID)
  assert.deepEqual(audits.map((audit) => audit.outcome), ["intent", "command_failed:target_rejected"])
  // A rejected target is never followed by a result ("verified") audit.
  assert.equal(audits.some((audit) => audit.outcome === "verified"), false)
})

test("an upstream timeout maps to 503 and is audited as a failure, never accepted", async () => {
  const timeout: CommandCentreCommandResult = { state: "service_unavailable", reason: "timeout" }
  const { deps, audits, sent } = harness({ sendCommand: async () => timeout })
  const result = await executeCommandCentreCommand(deps)
  assert.equal(sent.length, 0)
  assert.equal(result.status, 503)
  assert.equal(result.body.ok, false)
  assert.equal(result.body.state, "service_unavailable")
  assert.equal(result.body.verified, undefined)
  assert.deepEqual(audits.map((audit) => audit.outcome), ["intent", "command_failed:service_unavailable"])
})

test("upstream error states map to their documented status codes", async () => {
  const cases: Array<[CommandCentreCommandResult, number]> = [
    [{ state: "authentication_failed" }, 502],
    [{ state: "permission_denied" }, 403],
    [{ state: "contract_mismatch" }, 502],
    [{ state: "rate_limited" }, 429],
    [{ state: "endpoint_not_found" }, 502],
    [{ state: "request_rejected", status: 418 }, 502],
    [{ state: "upstream_error", status: 500 }, 502],
  ]
  for (const [upstream, expected] of cases) {
    const { deps } = harness({ sendCommand: async () => upstream })
    const result = await executeCommandCentreCommand(deps)
    assert.equal(result.status, expected, JSON.stringify(upstream))
    assert.equal(result.body.ok, false)
    assert.equal(result.body.verified, undefined)
  }
})

test("audit details never include credential or assertion material", async () => {
  const { deps, audits } = harness()
  await executeCommandCentreCommand(deps)
  const serialized = JSON.stringify(audits)
  for (const forbidden of ["deviceToken", "DEVICE_TOKEN", "privateKey", "signature", "assertion", "FX1-OWNER-SESSION-V1"]) {
    assert.equal(serialized.includes(forbidden), false, `audit leaked ${forbidden}`)
  }
  for (const audit of audits) {
    assert.equal(audit.actor, OWNER_EMAIL)
    assert.equal(typeof audit.detail.commandId, "string")
    assert.equal(audit.detail.command, "verify-device")
  }
  assert.equal(audits[1].detail.targetDeviceVerification, "verified")
  assert.equal(audits[1].detail.verified, true)
})
