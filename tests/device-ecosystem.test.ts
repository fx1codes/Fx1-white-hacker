import test from "node:test"
import assert from "node:assert/strict"
import { DEVICE_PLATFORMS } from "../lib/device-contract.ts"
import {
  ECOSYSTEM_TARGETS,
  deriveEcosystemReadiness,
  describeEcosystemTargets,
  ecosystemTargetById,
  type EcosystemDeviceRecord,
} from "../lib/device-ecosystem.ts"

const NOW = Date.parse("2026-12-25T10:00:00.000Z")

function device(overrides: Partial<EcosystemDeviceRecord>): EcosystemDeviceRecord {
  return {
    id: "11111111-1111-4111-8111-111111111111",
    name: "Test device",
    platform: "windows",
    platformDetail: "Windows 11",
    status: "authorized",
    permissionProfile: "standard",
    lastSeenAt: new Date(NOW - 60_000).toISOString(),
    registeredAt: new Date(NOW - 86_400_000).toISOString(),
    platformVerified: false,
    ownerEmail: "owner@white-hacker.example.test",
    ...overrides,
  }
}

test("the ecosystem defines exactly the five delegated device targets", () => {
  assert.deepEqual(ECOSYSTEM_TARGETS.map((target) => target.id), [
    "windows_laptop",
    "kali_wsl2",
    "iphone",
    "itel_android",
    "samsung_ue37d6500",
  ])
  assert.match(ecosystemTargetById("samsung_ue37d6500").label, /UE37D6500/)

  for (const target of ECOSYSTEM_TARGETS) {
    const platform = DEVICE_PLATFORMS.find((entry) => entry.id === target.platform)
    assert.ok(platform, `platform ${target.platform} must exist in the device contract`)
    for (const detail of target.platformDetails) {
      assert.ok((platform.variants as readonly string[]).includes(detail), `${detail} must be a supported ${target.platform} device type`)
    }
    assert.equal(target.ownerApprovalRequired, true)
    assert.ok(target.identityProof.length > 0)
    assert.ok(target.permissionScopes.length > 0)
    assert.ok(target.revocation.length > 0)
    assert.ok(target.connectionStatusModel.length > 0)
    assert.ok(target.externalDependencies.length > 0)
    if (target.enrollment.preparation === "capability_profile_only") {
      assert.ok(target.externalDependencies.length > 0)
    }
  }
  assert.equal(describeEcosystemTargets().length, 5)
})

test("the Samsung UE37D6500 profile is honest about unsupported interfaces", () => {
  const tv = ecosystemTargetById("samsung_ue37d6500")
  assert.equal(tv.enrollment.method, "none_available")
  assert.equal(tv.enrollment.preparation, "capability_profile_only")
  assert.equal(tv.permissionProfiles.standard, false)
  assert.equal(tv.permissionProfiles.monitor, true)
  assert.ok(tv.unsupportedCapabilities.some((item) => /SmartThings/i.test(item)))
  assert.ok(tv.unsupportedCapabilities.some((item) => /8002|Tizen/i.test(item)))
  assert.ok(tv.unsupportedCapabilities.some((item) => /remote actions|unrestricted/i.test(item)))
  assert.ok(tv.capabilities.every((item) => !/remote control/i.test(item)))
  assert.ok(tv.research)
  assert.equal(tv.research?.verifiedOnPhysicalDevice, false)
  assert.equal(tv.research?.enabledInWhiteHacker, false)
  assert.match(tv.research?.summary ?? "", /SmartThings/)
  assert.match(tv.research?.summary ?? "", /55000/)
  assert.match(tv.identityProof, /None implemented/i)
  assert.match(tv.limitations.join(" "), /not verified|not enabled/i)
})

test("readiness is derived only from registered records and never invents device IDs", () => {
  const empty = deriveEcosystemReadiness([], NOW)
  assert.equal(empty.entries.length, 5)
  for (const entry of empty.entries) {
    assert.equal(entry.registered, false)
    assert.equal(entry.deviceId, null)
    assert.equal(entry.state, "not_registered")
    assert.equal(entry.connection, "unknown")
    assert.equal(entry.shadowcoreCapable, false)
    assert.match(entry.note, /No device record/)
  }
  assert.deepEqual(empty.summary, { targets: 5, registered: 0, authorized: 0, online: 0, pendingApproval: 0 })

  const windowsId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
  const kaliId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
  const iphoneId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
  const androidId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
  const tvId = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"

  const result = deriveEcosystemReadiness([
    device({ id: windowsId, name: "Windows laptop", platform: "windows", platformDetail: "Windows 11" }),
    device({ id: kaliId, name: "Kali WSL2", platform: "linux", platformDetail: "Kali Linux (WSL2)" }),
    device({ id: iphoneId, name: "iPhone", platform: "apple", platformDetail: "iPhone", status: "paired", permissionProfile: "none", lastSeenAt: null }),
    device({ id: androidId, name: "itel", platform: "android", platformDetail: "Android smartphone", status: "revoked", permissionProfile: "none", lastSeenAt: new Date(NOW - 30_000).toISOString() }),
    device({ id: tvId, name: "Samsung UE37D6500", platform: "other", platformDetail: "Smart TV", status: "authorized", permissionProfile: "standard", lastSeenAt: null }),
  ], NOW)

  const byId = new Map(result.entries.map((entry) => [entry.targetId, entry]))
  assert.equal(byId.get("windows_laptop")?.deviceId, windowsId)
  assert.equal(byId.get("windows_laptop")?.connection, "online")
  assert.equal(byId.get("windows_laptop")?.shadowcoreCapable, true)
  assert.equal(byId.get("kali_wsl2")?.deviceId, kaliId)
  assert.equal(byId.get("kali_wsl2")?.shadowcoreCapable, true)
  assert.equal(byId.get("iphone")?.state, "paired")
  assert.equal(byId.get("iphone")?.pendingOwnerApproval, true)
  assert.equal(byId.get("iphone")?.connection, "offline")
  assert.equal(byId.get("itel_android")?.state, "revoked")
  assert.equal(byId.get("itel_android")?.connection, "unknown")
  assert.equal(byId.get("itel_android")?.shadowcoreCapable, false)
  // A Smart TV can never be SHADOWCORE-capable or report online without a real heartbeat.
  assert.equal(byId.get("samsung_ue37d6500")?.shadowcoreCapable, false)
  assert.equal(byId.get("samsung_ue37d6500")?.connection, "offline")
  assert.deepEqual(result.summary, { targets: 5, registered: 5, authorized: 3, online: 2, pendingApproval: 1 })
})

test("Kali Linux (WSL2) is a supported Linux device type", () => {
  const linux = DEVICE_PLATFORMS.find((entry) => entry.id === "linux")
  assert.ok(linux)
  assert.ok((linux.variants as readonly string[]).includes("Kali Linux"))
  assert.ok((linux.variants as readonly string[]).includes("Kali Linux (WSL2)"))
})
