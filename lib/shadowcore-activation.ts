import type { ShadowcoreCheckState, ShadowcoreDiagnostics } from "./shadowcore-client.ts"
import type { ShadowcoreConfigCheck } from "./shadowcore-config.ts"
import type { RevocationSummary } from "./shadowcore-revocations.ts"

/**
 * Derives the nine-step SHADOWCORE activation checklist from the validated
 * configuration and the last signed probe. Configuration-only steps can be
 * satisfied locally; every SHADOWCORE-facing step stays pending or unverified
 * until a real signed request returns the expected response. Secret values are
 * never read or included here.
 */

export type ShadowcoreActivationItemId =
  | "private_key_configured"
  | "service_key_id_configured"
  | "public_key_registered"
  | "service_identity_authenticated"
  | "heart_verified"
  | "brain_authorized"
  | "mind_available"
  | "device_enrolled"
  | "revocations_synchronized"

export type ShadowcoreActivationItemState = "complete" | "pending" | "blocked" | "unverified"

export type ShadowcoreActivationItem = {
  id: ShadowcoreActivationItemId
  label: string
  state: ShadowcoreActivationItemState
  verifiedBy: "configuration" | "signed_probe" | "revocation_queue" | null
  detail: string
}

export type ShadowcoreActivationChecklist = {
  items: ShadowcoreActivationItem[]
  complete: number
  total: number
  readyForActivation: boolean
}

export type ShadowcoreActivationInput = {
  checks: ShadowcoreConfigCheck[]
  publicKeyFingerprint?: string | null
  deviceCredential: { configured: boolean; valid: boolean; anyPresent: boolean }
  diagnostics?: ShadowcoreDiagnostics | null
  revocations?: RevocationSummary | null
}

type GateResult = { state: ShadowcoreActivationItemState; detail: string } | null

function fieldCheck(checks: ShadowcoreConfigCheck[], field: string): ShadowcoreConfigCheck | undefined {
  return checks.find((check) => check.field === field)
}

function describeSource(check: ShadowcoreConfigCheck): string {
  if (check.source === "environment") return "environment variable"
  if (check.source === "portal") return "encrypted portal store"
  return "configuration"
}

function configItem(
  id: ShadowcoreActivationItemId,
  label: string,
  check: ShadowcoreConfigCheck | undefined,
  missingDetail: string,
  completeDetail: string,
): ShadowcoreActivationItem {
  if (!check || !check.present) {
    return { id, label, state: "pending", verifiedBy: "configuration", detail: missingDetail }
  }
  if (!check.valid) {
    return {
      id,
      label,
      state: "blocked",
      verifiedBy: "configuration",
      detail: check.issue ?? "The configured value is invalid.",
    }
  }
  return {
    id,
    label,
    state: "complete",
    verifiedBy: "configuration",
    detail: `${completeDetail} Source: ${describeSource(check)}.`,
  }
}

function verifyGate(diagnostics: ShadowcoreDiagnostics | null | undefined, item: string): GateResult {
  if (!diagnostics) {
    return { state: "unverified", detail: `Run a signed probe in Settings & integrations to verify: ${item}.` }
  }
  const state: ShadowcoreCheckState = diagnostics.verify.state
  if (state === "verified") return null
  switch (state) {
    case "not_configured":
      return {
        state: "pending",
        detail: "Configure SHADOWCORE_ORIGIN, SHADOWCORE_SERVICE_KEY_ID and SHADOWCORE_SERVICE_PRIVATE_KEY, then run a probe.",
      }
    case "configuration_error":
      return {
        state: "blocked",
        detail: "The service channel configuration is incomplete or invalid, so no signed request could be created.",
      }
    case "authentication_failed":
      return {
        state: "blocked",
        detail: "HEART rejected the signed identity (HTTP 401). Confirm the public key registered for this key ID matches the configured private key.",
      }
    case "permission_denied":
      return {
        state: "blocked",
        detail: "HEART denied the permission required for this service identity.",
      }
    case "endpoint_missing":
      return {
        state: "blocked",
        detail: "The SHADOWCORE verification endpoint was not found (HTTP 404). Check SHADOWCORE_ORIGIN.",
      }
    case "rate_limited":
      return { state: "pending", detail: "SHADOWCORE rate-limited the probe. Retry shortly." }
    case "unavailable":
      return { state: "pending", detail: "SHADOWCORE was unreachable during the last probe. Retry the probe." }
    case "rejected":
    default:
      return {
        state: "blocked",
        detail: "SHADOWCORE returned a response that did not satisfy the verified identity contract.",
      }
  }
}

function learningState(diagnostics: ShadowcoreDiagnostics | null | undefined): GateResult {
  if (!diagnostics) {
    return { state: "unverified", detail: "Run a signed probe in Settings & integrations to verify MIND availability." }
  }
  const state: ShadowcoreCheckState = diagnostics.learning.state
  if (state === "verified") return null
  const detailFor: Record<ShadowcoreCheckState, GateResult> = {
    verified: null,
    not_configured: {
      state: "pending",
      detail: "Configure the service channel, then run a probe to read the MIND learning storage state.",
    },
    configuration_error: { state: "blocked", detail: "The service channel configuration is invalid." },
    authentication_failed: {
      state: "blocked",
      detail: "HEART rejected the signed request for the learning status endpoint (HTTP 401).",
    },
    permission_denied: {
      state: "blocked",
      detail: "HEART did not grant service:status:read, so the MIND learning storage state cannot be read.",
    },
    endpoint_missing: {
      state: "blocked",
      detail: "The MIND learning status endpoint was not found (HTTP 404) on this SHADOWCORE deployment.",
    },
    rate_limited: { state: "pending", detail: "SHADOWCORE rate-limited the learning status probe. Retry shortly." },
    unavailable: { state: "pending", detail: "The MIND learning status endpoint was unreachable. Retry the probe." },
    rejected: { state: "blocked", detail: "SHADOWCORE returned an unexpected learning status response." },
  }
  return detailFor[state] ?? { state: "pending", detail: "MIND learning storage state could not be verified." }
}

export function buildShadowcoreActivationChecklist(input: ShadowcoreActivationInput): ShadowcoreActivationChecklist {
  const { checks, diagnostics, revocations } = input
  const items: ShadowcoreActivationItem[] = []

  const privateKeyCheck = fieldCheck(checks, "privateKey")
  items.push(configItem(
    "private_key_configured",
    "Private key configured",
    privateKeyCheck,
    "Set SHADOWCORE_SERVICE_PRIVATE_KEY to the Ed25519 PKCS#8 PEM private key (environment variable or encrypted portal store).",
    input.publicKeyFingerprint
      ? `A valid Ed25519 PKCS#8 signing key is loaded; its derived public key fingerprint is ${input.publicKeyFingerprint}. Private key material is never returned.`
      : "A valid Ed25519 PKCS#8 signing key is loaded.",
  ))

  items.push(configItem(
    "service_key_id_configured",
    "Service key ID configured",
    fieldCheck(checks, "keyId"),
    "Set SHADOWCORE_SERVICE_KEY_ID to the key ID provisioned in SHADOWCORE (for example white-hacker-5682645665f0).",
    "The service key ID matches the SHADOWCORE key ID pattern.",
  ))

  const gate = verifyGate(diagnostics, "the signed service identity")
  const verified = Boolean(diagnostics) && diagnostics?.verify.state === "verified"

  items.push(verified
    ? {
        id: "public_key_registered",
        label: "Public key registered in SHADOWCORE",
        state: "complete",
        verifiedBy: "signed_probe",
        detail: `HEART accepted a signed request for the configured key ID${input.publicKeyFingerprint ? ` (public key fingerprint ${input.publicKeyFingerprint})` : ""}.`,
      }
    : {
        id: "public_key_registered",
        label: "Public key registered in SHADOWCORE",
        state: gate?.state ?? "unverified",
        verifiedBy: "signed_probe",
        detail: gate?.detail ?? "The registered public key has not been verified by a signed request yet.",
      })

  items.push(verified
    ? {
        id: "service_identity_authenticated",
        label: "Service identity authenticated",
        state: "complete",
        verifiedBy: "signed_probe",
        detail: "HEART authenticated the white-hacker service identity with a valid FX1-SERVICE-REQUEST-V1 signature.",
      }
    : {
        id: "service_identity_authenticated",
        label: "Service identity authenticated",
        state: gate?.state ?? "unverified",
        verifiedBy: "signed_probe",
        detail: gate?.detail ?? "No signed request has authenticated this service identity yet.",
      })

  if (verified && diagnostics) {
    const granted = diagnostics.verify.permissions ?? []
    items.push({
      id: "heart_verified",
      label: "HEART verified",
      state: "complete",
      verifiedBy: "signed_probe",
      detail: `HEART auth/verify succeeded and returned permissions: ${granted.length > 0 ? granted.join(", ") : "none"}.`,
    })
  } else {
    items.push({
      id: "heart_verified",
      label: "HEART verified",
      state: gate?.state ?? "unverified",
      verifiedBy: "signed_probe",
      detail: gate?.detail ?? "HEART has not verified this service identity yet.",
    })
  }

  if (!verified || !diagnostics) {
    items.push({
      id: "brain_authorized",
      label: "BRAIN authorized",
      state: gate?.state ?? "unverified",
      verifiedBy: "signed_probe",
      detail: gate?.detail ?? "BRAIN authorization requires a verified HEART identity first.",
    })
  } else {
    const granted = diagnostics.verify.permissions ?? []
    if (!granted.includes("brain:query")) {
      items.push({
        id: "brain_authorized",
        label: "BRAIN authorized",
        state: "blocked",
        verifiedBy: "signed_probe",
        detail: "HEART did not grant brain:query for this service identity. Request it from the SHADOWCORE administrator.",
      })
    } else if (!input.deviceCredential.valid) {
      items.push({
        id: "brain_authorized",
        label: "BRAIN authorized",
        state: input.deviceCredential.anyPresent ? "blocked" : "pending",
        verifiedBy: "signed_probe",
        detail: "BRAIN queries require an enrolled FX1 device credential (FX1_DEVICE_ID and FX1_DEVICE_TOKEN).",
      })
    } else if (diagnostics.capabilities.state !== "verified") {
      items.push({
        id: "brain_authorized",
        label: "BRAIN authorized",
        state: diagnostics.capabilities.state === "not_configured" ? "pending" : "blocked",
        verifiedBy: "signed_probe",
        detail: `HEART grants brain:query, but the signed /capabilities declaration could not be verified (${diagnostics.capabilities.state}).`,
      })
    } else {
      items.push({
        id: "brain_authorized",
        label: "BRAIN authorized",
        state: "complete",
        verifiedBy: "signed_probe",
        detail: "HEART grants brain:query, the FX1 device credential is valid, and SHADOWCORE declares BRAIN reasoning. No inference was triggered by the probe.",
      })
    }
  }

  if (diagnostics && diagnostics.learning.state === "verified") {
    const storage = diagnostics.learning.storage ? ` (${diagnostics.learning.storage})` : ""
    items.push({
      id: "mind_available",
      label: "MIND available",
      state: "complete",
      verifiedBy: "signed_probe",
      detail: `The signed learning status probe verified MIND learning storage${storage}.${input.deviceCredential.valid ? "" : " Approved knowledge retrieval still requires the FX1 device credential."}`,
    })
  } else {
    const state = learningState(diagnostics)
    items.push({
      id: "mind_available",
      label: "MIND available",
      state: state?.state ?? (diagnostics ? "pending" : "unverified"),
      verifiedBy: "signed_probe",
      detail: state?.detail ?? "MIND learning storage state could not be verified.",
    })
  }

  const deviceIdCheck = fieldCheck(checks, "deviceId")
  const deviceTokenCheck = fieldCheck(checks, "deviceToken")
  if (input.deviceCredential.valid) {
    items.push({
      id: "device_enrolled",
      label: "Device enrolled",
      state: "complete",
      verifiedBy: "configuration",
      detail: "FX1_DEVICE_ID and FX1_DEVICE_TOKEN are configured with valid formats. Enrollment is approved by the FX1 account owner in SHADOWCORE; the first device-authorized BRAIN or MIND call proves it end to end.",
    })
  } else if (input.deviceCredential.anyPresent) {
    const issues = [deviceIdCheck, deviceTokenCheck]
      .filter((check): check is ShadowcoreConfigCheck => Boolean(check?.present && !check.valid))
      .map((check) => `${check.envName}: ${check.issue ?? "invalid"}`)
    items.push({
      id: "device_enrolled",
      label: "Device enrolled",
      state: "blocked",
      verifiedBy: "configuration",
      detail: issues.length > 0
        ? issues.join(" ")
        : "The FX1 device credential is incomplete; set both FX1_DEVICE_ID and FX1_DEVICE_TOKEN.",
    })
  } else {
    items.push({
      id: "device_enrolled",
      label: "Device enrolled",
      state: "pending",
      verifiedBy: "configuration",
      detail: "Have the FX1 account owner enroll this deployment in SHADOWCORE, then set FX1_DEVICE_ID and FX1_DEVICE_TOKEN.",
    })
  }

  if (!revocations) {
    items.push({
      id: "revocations_synchronized",
      label: "Revocations synchronized",
      state: "unverified",
      verifiedBy: "revocation_queue",
      detail: "Run a probe to read the revocation outbox state.",
    })
  } else if (revocations.lastError === "revocation_store_unavailable") {
    items.push({
      id: "revocations_synchronized",
      label: "Revocations synchronized",
      state: "blocked",
      verifiedBy: "revocation_queue",
      detail: "The revocation outbox store is unavailable, so delivery state cannot be confirmed.",
    })
  } else if (revocations.failed > 0) {
    items.push({
      id: "revocations_synchronized",
      label: "Revocations synchronized",
      state: "blocked",
      verifiedBy: "revocation_queue",
      detail: `${revocations.failed} revocation(s) failed delivery${revocations.lastError ? ` (last error: ${revocations.lastError})` : ""}.`,
    })
  } else if (revocations.pending > 0) {
    items.push({
      id: "revocations_synchronized",
      label: "Revocations synchronized",
      state: "pending",
      verifiedBy: "revocation_queue",
      detail: `${revocations.pending} revocation(s) are queued for SHADOWCORE${revocations.lastError ? ` (last error: ${revocations.lastError})` : ""}. They retry on the next probe; nothing is discarded.`,
    })
  } else {
    items.push({
      id: "revocations_synchronized",
      label: "Revocations synchronized",
      state: "complete",
      verifiedBy: "revocation_queue",
      detail: revocations.total === 0
        ? "No revocations are queued."
        : `${revocations.delivered} revocation(s) delivered to SHADOWCORE; nothing pending.`,
    })
  }

  const complete = items.filter((item) => item.state === "complete").length
  return {
    items,
    complete,
    total: items.length,
    readyForActivation: complete === items.length,
  }
}
