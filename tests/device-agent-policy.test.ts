import test from "node:test"
import assert from "node:assert/strict"
import {
  AGENT_DIAGNOSTIC_PROBES,
  DIAGNOSTIC_PROBE_IDS,
  agentPlatformFor,
  describeRestrictedCommandPolicy,
  deviceSupportsRemoteActions,
  evaluatePermissionProfileGrant,
  evaluateRestrictedCommand,
  isDiagnosticProbeId,
  validateDiagnosticProbe,
} from "../lib/device-agent-policy.ts"
import { validateDeviceActionInput } from "../lib/device-contract.ts"

const KALI = { platform: "linux", platformDetail: "Kali Linux (WSL2)", status: "authorized", permissionProfile: "standard" }
const WINDOWS = { platform: "windows", platformDetail: "Windows 11", status: "authorized", permissionProfile: "standard" }

test("only named read-only diagnostic probes are allowlisted", () => {
  assert.deepEqual(DIAGNOSTIC_PROBE_IDS, ["os_identity", "network_interfaces", "disk_usage", "uptime"])
  for (const id of DIAGNOSTIC_PROBE_IDS) {
    assert.equal(isDiagnosticProbeId(id), true)
    assert.equal(validateDiagnosticProbe(id).ok, true)
    assert.equal(AGENT_DIAGNOSTIC_PROBES[id].label.length > 0, true)
  }
  for (const value of ["shell", "os_identity --all", "os_identity;rm -rf /", "OS_IDENTITY", "", null, undefined, 1, ["os_identity"], { probe: "os_identity" }]) {
    assert.equal(validateDiagnosticProbe(value).ok, false, `expected ${JSON.stringify(value)} to be rejected`)
  }
})

test("restricted commands accept only allowlisted probes on authorized Linux and Windows agents", () => {
  const linux = evaluateRestrictedCommand(KALI, "disk_usage")
  assert.equal(linux.allowed, true)
  if (linux.allowed) {
    assert.equal(linux.probe, "disk_usage")
    assert.equal(linux.scope, "agent:diagnostic")
    assert.equal(linux.readOnly, true)
    assert.deepEqual(linux.arguments, [])
  }
  assert.equal(evaluateRestrictedCommand(WINDOWS, "os_identity").allowed, true)

  const monitor = evaluateRestrictedCommand({ ...KALI, permissionProfile: "monitor" }, "uptime")
  assert.equal(monitor.allowed, false)
  if (!monitor.allowed) assert.equal(monitor.code, "permission_profile_insufficient")

  const revoked = evaluateRestrictedCommand({ ...KALI, status: "revoked" }, "uptime")
  assert.equal(revoked.allowed, false)
  if (!revoked.allowed) assert.equal(revoked.code, "device_not_authorized")

  const phone = evaluateRestrictedCommand({ platform: "android", platformDetail: "Android smartphone", status: "authorized", permissionProfile: "standard" }, "uptime")
  assert.equal(phone.allowed, false)
  if (!phone.allowed) assert.equal(phone.code, "agent_not_supported")

  const tv = evaluateRestrictedCommand({ platform: "other", platformDetail: "Smart TV", status: "authorized", permissionProfile: "standard" }, "uptime")
  assert.equal(tv.allowed, false)
  if (!tv.allowed) assert.equal(tv.code, "agent_not_supported")

  const injected = evaluateRestrictedCommand(KALI, "uptime\nrm -rf /")
  assert.equal(injected.allowed, false)
  if (!injected.allowed) assert.equal(injected.code, "probe_not_allowlisted")

  const policy = describeRestrictedCommandPolicy()
  assert.equal(policy.scope, "agent:diagnostic")
  assert.equal(policy.probes.length, 4)
  assert.match(policy.statement, /no shell|no arbitrary command/i)
})

test("remote actions and the standard profile exclude Smart TVs and companion-less records", () => {
  assert.equal(deviceSupportsRemoteActions("android", "Android smartphone"), true)
  assert.equal(deviceSupportsRemoteActions("apple", "iPhone"), true)
  assert.equal(deviceSupportsRemoteActions("apple", "iPad"), true)
  assert.equal(deviceSupportsRemoteActions("windows", "Windows 11"), true)
  assert.equal(deviceSupportsRemoteActions("linux", "Kali Linux"), true)
  assert.equal(deviceSupportsRemoteActions("other", "Smart TV"), false)
  assert.equal(deviceSupportsRemoteActions("apple", "macOS (planned)"), false)
  assert.equal(deviceSupportsRemoteActions("other", "Local-network device"), false)

  const tvStandard = evaluatePermissionProfileGrant({ platform: "other", platformDetail: "Smart TV" }, "standard")
  assert.equal(tvStandard.allowed, false)
  if (!tvStandard.allowed) assert.equal(tvStandard.code, "remote_actions_unsupported")
  assert.equal(evaluatePermissionProfileGrant({ platform: "other", platformDetail: "Smart TV" }, "monitor").allowed, true)
  assert.equal(evaluatePermissionProfileGrant({ platform: "android", platformDetail: "Android smartphone" }, "standard").allowed, true)
  assert.equal(evaluatePermissionProfileGrant({ platform: "apple", platformDetail: "macOS (planned)" }, "standard").allowed, false)
  assert.equal(evaluatePermissionProfileGrant({ platform: "android", platformDetail: "Android smartphone" }, "root").allowed, false)
  assert.equal(agentPlatformFor("linux"), "linux")
  assert.equal(agentPlatformFor("android"), null)
})

test("device action input validates restricted probes and never accepts arbitrary commands", () => {
  assert.equal(validateDeviceActionInput({ type: "shell", confirmed: true }).ok, false)
  assert.equal(validateDeviceActionInput({ type: "diagnostic_probe", confirmed: true }).ok, false)
  assert.equal(validateDeviceActionInput({ type: "diagnostic_probe", confirmed: true, probe: "shell", command: "id" }).ok, false)
  assert.equal(validateDeviceActionInput({ type: "diagnostic_probe", confirmed: true, probe: "uptime", args: ["-a"] }).ok, true)
  const accepted = validateDeviceActionInput({ type: "diagnostic_probe", confirmed: true, probe: "network_interfaces" })
  assert.equal(accepted.ok, true)
  if (accepted.ok) {
    assert.equal(accepted.value.type, "diagnostic_probe")
    assert.equal(accepted.value.probe, "network_interfaces")
    assert.equal(accepted.value.message, null)
  }
})
