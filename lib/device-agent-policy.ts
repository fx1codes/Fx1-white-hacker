/**
 * Restricted permission policy for day-to-day device integration.
 *
 * Windows and Kali/WSL2 use a companion agent that may run a small, fixed set
 * of read-only diagnostic probes. There is no shell, no free-form command and
 * no argument channel. Smart TVs cannot receive remote actions at all.
 */

export type DevicePolicySnapshot = {
  platform: string
  platformDetail?: string | null
  status: string
  permissionProfile: string
}

export const AGENT_PLATFORMS = ["windows", "linux"] as const
export type AgentPlatform = (typeof AGENT_PLATFORMS)[number]

export const AGENT_DIAGNOSTIC_SCOPE = "agent:diagnostic"

export const AGENT_DIAGNOSTIC_PROBES = {
  os_identity: {
    label: "OS identity",
    description: "Reads the operating-system name, version and architecture.",
  },
  network_interfaces: {
    label: "Network interfaces",
    description: "Reads interface names, addresses and link state.",
  },
  disk_usage: {
    label: "Disk usage",
    description: "Reads filesystem mount points and free space.",
  },
  uptime: {
    label: "Uptime",
    description: "Reads system uptime and boot time.",
  },
} as const

export type DiagnosticProbeId = keyof typeof AGENT_DIAGNOSTIC_PROBES

export const DIAGNOSTIC_PROBE_IDS = Object.keys(AGENT_DIAGNOSTIC_PROBES) as DiagnosticProbeId[]

export function isDiagnosticProbeId(value: unknown): value is DiagnosticProbeId {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(AGENT_DIAGNOSTIC_PROBES, value)
}

export type DiagnosticProbeValidation =
  | { ok: true; value: DiagnosticProbeId }
  | { ok: false; error: string }

export function validateDiagnosticProbe(value: unknown): DiagnosticProbeValidation {
  if (value === undefined || value === null || value === "") {
    return { ok: false, error: "A diagnostic probe id is required." }
  }
  if (typeof value !== "string" || value.length > 64) {
    return { ok: false, error: "Diagnostic probes must be one of the allowlisted read-only probe ids." }
  }
  if (!isDiagnosticProbeId(value)) {
    return { ok: false, error: "That diagnostic probe is not allowlisted. Arbitrary commands and arguments are not permitted." }
  }
  return { ok: true, value }
}

export function agentPlatformFor(platform: string): AgentPlatform | null {
  return (AGENT_PLATFORMS as readonly string[]).includes(platform) ? platform as AgentPlatform : null
}

/**
 * Companion web enrolment is limited to Android and iPhone/iPad. Windows and
 * Kali/WSL2 are covered by the agent contract. Smart TV and generic "other"
 * records have no companion and therefore cannot receive remote actions.
 */
export function deviceSupportsRemoteActions(platform: string, platformDetail?: string | null): boolean {
  if (platform === "android") return true
  if (platform === "apple") return platformDetail === "iPhone" || platformDetail === "iPad"
  if (agentPlatformFor(platform)) return true
  return false
}

export type PermissionGrantEvaluation =
  | { allowed: true }
  | { allowed: false; code: "invalid_profile" | "remote_actions_unsupported"; reason: string }

export function evaluatePermissionProfileGrant(
  device: Pick<DevicePolicySnapshot, "platform" | "platformDetail">,
  permissionProfile: unknown,
): PermissionGrantEvaluation {
  if (permissionProfile !== "monitor" && permissionProfile !== "standard") {
    return { allowed: false, code: "invalid_profile", reason: "Choose a supported permission profile (monitor or standard)." }
  }
  if (permissionProfile === "standard" && !deviceSupportsRemoteActions(device.platform, device.platformDetail)) {
    const isSmartTv = device.platform === "other" && device.platformDetail === "Smart TV"
    return {
      allowed: false,
      code: "remote_actions_unsupported",
      reason: isSmartTv
        ? "A Smart TV has no companion or agent, so it cannot receive remote actions. The monitor profile is the maximum available for this device type."
        : "This device type has no companion or agent and cannot receive remote actions. Use the monitor profile for status-only registration.",
    }
  }
  return { allowed: true }
}

export type RestrictedCommandEvaluation =
  | {
      allowed: true
      probe: DiagnosticProbeId
      label: string
      scope: typeof AGENT_DIAGNOSTIC_SCOPE
      readOnly: true
      arguments: []
    }
  | {
      allowed: false
      code: "probe_not_allowlisted" | "agent_not_supported" | "device_not_authorized" | "permission_profile_insufficient"
      reason: string
    }

/**
 * Evaluates whether an owner-approved restricted diagnostic probe can be queued
 * for a device. Only named, read-only probes with no arguments are accepted.
 */
export function evaluateRestrictedCommand(
  device: DevicePolicySnapshot,
  probe: unknown,
): RestrictedCommandEvaluation {
  const validated = validateDiagnosticProbe(probe)
  if (!validated.ok) return { allowed: false, code: "probe_not_allowlisted", reason: validated.error }
  if (!agentPlatformFor(device.platform)) {
    return {
      allowed: false,
      code: "agent_not_supported",
      reason: "Restricted diagnostic probes require the Windows or Kali/WSL2 companion agent.",
    }
  }
  if (device.status !== "authorized") {
    return {
      allowed: false,
      code: "device_not_authorized",
      reason: "Only an owner-authorized device can run a restricted diagnostic probe.",
    }
  }
  if (device.permissionProfile !== "standard") {
    return {
      allowed: false,
      code: "permission_profile_insufficient",
      reason: "The standard permission profile is required for restricted diagnostic probes.",
    }
  }
  const definition = AGENT_DIAGNOSTIC_PROBES[validated.value]
  return {
    allowed: true,
    probe: validated.value,
    label: definition.label,
    scope: AGENT_DIAGNOSTIC_SCOPE,
    readOnly: true,
    arguments: [],
  }
}

export function describeRestrictedCommandPolicy() {
  return {
    scope: AGENT_DIAGNOSTIC_SCOPE,
    probes: DIAGNOSTIC_PROBE_IDS.map((id) => ({ id, label: AGENT_DIAGNOSTIC_PROBES[id].label, description: AGENT_DIAGNOSTIC_PROBES[id].description, readOnly: true })),
    statement: "Only these named, read-only probes can be queued. Probe requests take no arguments. There is no shell, no arbitrary command execution, no file transfer and no screen control.",
  }
}
