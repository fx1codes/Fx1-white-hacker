/**
 * Runtime device inspection contract shared by the companion (client) and the
 * server. Every field is something the physical device reported at runtime;
 * nothing is inferred from the device registration record. Missing APIs are
 * reported as unsupported/null rather than assumed.
 */

export const INSPECTION_PLATFORMS = ["android", "ios", "other"] as const
export type InspectionPlatform = (typeof INSPECTION_PLATFORMS)[number]

export const INSPECTION_PERMISSION_STATES = ["granted", "denied", "prompt", "unsupported"] as const
export type InspectionPermissionState = (typeof INSPECTION_PERMISSION_STATES)[number]

export const INSPECTION_API_KEYS = [
  "getUserMedia",
  "enumerateDevices",
  "speechRecognition",
  "notification",
  "serviceWorker",
  "pushManager",
  "platformAuthenticator",
  "bluetooth",
  "nfc",
  "vibration",
  "wakeLock",
  "share",
  "indexedDb",
  "webCrypto",
  "screenOrientation",
] as const
export type InspectionApiKey = (typeof INSPECTION_API_KEYS)[number]

export type DeviceInspectionReport = {
  platform: InspectionPlatform
  model: string
  manufacturer: string
  osVersion: string
  browser: string
  userAgent: string
  standalone: boolean
  secureContext: boolean
  storage: { quotaMb: number; usageMb: number; availableMb: number; persisted: boolean | null } | null
  memory: { deviceMemoryGb: number | null; hardwareConcurrency: number | null } | null
  display: { widthPx: number; heightPx: number; pixelRatio: number; colorDepth: number; touchPoints: number } | null
  network: { type: string; effectiveType: string; downlinkMbps: number | null; rttMs: number | null; saveData: boolean | null; online: boolean } | null
  permissions: Record<"microphone" | "camera" | "notifications" | "geolocation", InspectionPermissionState>
  apis: Partial<Record<InspectionApiKey, boolean>>
  devices: { cameras: number | null; microphones: number | null }
  platformAuthenticatorAvailable: boolean
}

export type InspectionValidation = { ok: true; value: DeviceInspectionReport | null } | { ok: false; error: string }

function text(value: unknown, max: number, label: string): { ok: true; value: string } | { ok: false; error: string } {
  if (value === undefined || value === null) return { ok: true, value: "" }
  if (typeof value !== "string") return { ok: false, error: `${label} must be a string.` }
  const trimmed = value.trim()
  if (trimmed.length > max) return { ok: false, error: `${label} is too long.` }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return { ok: false, error: `${label} contains unsupported characters.` }
  return { ok: true, value: trimmed }
}

function boundedNumber(value: unknown, min: number, max: number, integer = false): number | null {
  if (typeof value !== "number" || !Number.isFinite(value)) return null
  if (value < min || value > max) return null
  return integer ? Math.trunc(value) : value
}

function optionalNumber(value: unknown, min: number, max: number): number | null {
  if (value === undefined || value === null) return null
  return boundedNumber(value, min, max)
}

export function validateInspectionReport(input: unknown): InspectionValidation {
  if (input === undefined || input === null) return { ok: true, value: null }
  if (typeof input !== "object" || Array.isArray(input)) return { ok: false, error: "Inspection report must be an object." }
  const record = input as Record<string, unknown>

  if (typeof record.platform !== "string" || !(INSPECTION_PLATFORMS as readonly string[]).includes(record.platform)) {
    return { ok: false, error: "Inspection platform must be android, ios or other." }
  }
  const model = text(record.model, 80, "Device model")
  const manufacturer = text(record.manufacturer, 60, "Manufacturer")
  const osVersion = text(record.osVersion, 60, "Operating-system version")
  const browser = text(record.browser, 60, "Browser")
  const userAgent = text(record.userAgent, 300, "User agent")
  for (const field of [model, manufacturer, osVersion, browser, userAgent]) {
    if (!field.ok) return { ok: false, error: field.error }
  }
  if (typeof record.standalone !== "boolean" || typeof record.secureContext !== "boolean") {
    return { ok: false, error: "Inspection display flags must be booleans." }
  }

  let storage: DeviceInspectionReport["storage"] = null
  if (record.storage !== undefined && record.storage !== null) {
    if (typeof record.storage !== "object" || Array.isArray(record.storage)) return { ok: false, error: "Storage report is invalid." }
    const raw = record.storage as Record<string, unknown>
    const quotaMb = boundedNumber(raw.quotaMb, 0, 1_000_000_000, true)
    const usageMb = boundedNumber(raw.usageMb, 0, 1_000_000_000, true)
    const availableMb = boundedNumber(raw.availableMb, 0, 1_000_000_000, true)
    if (quotaMb === null || usageMb === null || availableMb === null) return { ok: false, error: "Storage report is invalid." }
    const persisted = raw.persisted === null || raw.persisted === undefined ? null : raw.persisted
    if (persisted !== null && typeof persisted !== "boolean") return { ok: false, error: "Storage persistence flag is invalid." }
    storage = { quotaMb, usageMb, availableMb, persisted }
  }

  let memory: DeviceInspectionReport["memory"] = null
  if (record.memory !== undefined && record.memory !== null) {
    if (typeof record.memory !== "object" || Array.isArray(record.memory)) return { ok: false, error: "Memory report is invalid." }
    const raw = record.memory as Record<string, unknown>
    memory = {
      deviceMemoryGb: optionalNumber(raw.deviceMemoryGb, 0, 1_024),
      hardwareConcurrency: optionalNumber(raw.hardwareConcurrency, 0, 1_024),
    }
  }

  let display: DeviceInspectionReport["display"] = null
  if (record.display !== undefined && record.display !== null) {
    if (typeof record.display !== "object" || Array.isArray(record.display)) return { ok: false, error: "Display report is invalid." }
    const raw = record.display as Record<string, unknown>
    const widthPx = boundedNumber(raw.widthPx, 0, 20_000, true)
    const heightPx = boundedNumber(raw.heightPx, 0, 20_000, true)
    const pixelRatio = boundedNumber(raw.pixelRatio, 0, 20)
    const colorDepth = boundedNumber(raw.colorDepth, 0, 64, true)
    const touchPoints = boundedNumber(raw.touchPoints, 0, 32, true)
    if (widthPx === null || heightPx === null || pixelRatio === null || colorDepth === null || touchPoints === null) {
      return { ok: false, error: "Display report is invalid." }
    }
    display = { widthPx, heightPx, pixelRatio, colorDepth, touchPoints }
  }

  let network: DeviceInspectionReport["network"] = null
  if (record.network !== undefined && record.network !== null) {
    if (typeof record.network !== "object" || Array.isArray(record.network)) return { ok: false, error: "Network report is invalid." }
    const raw = record.network as Record<string, unknown>
    const type = typeof raw.type === "string" && /^[a-z0-9_-]{1,24}$/i.test(raw.type) ? raw.type : "unknown"
    const effectiveType = typeof raw.effectiveType === "string" && /^[a-z0-9_-]{1,24}$/i.test(raw.effectiveType) ? raw.effectiveType : "unknown"
    if (typeof raw.online !== "boolean") return { ok: false, error: "Network online flag is invalid." }
    const saveData = raw.saveData === null || raw.saveData === undefined ? null : raw.saveData
    if (saveData !== null && typeof saveData !== "boolean") return { ok: false, error: "Network saveData flag is invalid." }
    network = {
      type,
      effectiveType,
      downlinkMbps: optionalNumber(raw.downlinkMbps, 0, 1_000_000),
      rttMs: optionalNumber(raw.rttMs, 0, 600_000),
      saveData,
      online: raw.online,
    }
  }

  if (typeof record.permissions !== "object" || record.permissions === null || Array.isArray(record.permissions)) {
    return { ok: false, error: "Permission report is invalid." }
  }
  const rawPermissions = record.permissions as Record<string, unknown>
  const permissions = {} as DeviceInspectionReport["permissions"]
  for (const key of ["microphone", "camera", "notifications", "geolocation"] as const) {
    const state = rawPermissions[key]
    if (typeof state !== "string" || !(INSPECTION_PERMISSION_STATES as readonly string[]).includes(state)) {
      return { ok: false, error: "Permission states must be granted, denied, prompt or unsupported." }
    }
    permissions[key] = state as InspectionPermissionState
  }
  if (Object.keys(rawPermissions).length !== 4) return { ok: false, error: "Unsupported permission entry." }

  if (typeof record.apis !== "object" || record.apis === null || Array.isArray(record.apis)) {
    return { ok: false, error: "API support report is invalid." }
  }
  const rawApis = record.apis as Record<string, unknown>
  const apis: DeviceInspectionReport["apis"] = {}
  for (const [key, value] of Object.entries(rawApis)) {
    if (!(INSPECTION_API_KEYS as readonly string[]).includes(key)) return { ok: false, error: "Unsupported API support entry." }
    if (typeof value !== "boolean") return { ok: false, error: "API support values must be booleans." }
    apis[key as InspectionApiKey] = value
  }

  if (typeof record.devices !== "object" || record.devices === null || Array.isArray(record.devices)) {
    return { ok: false, error: "Input device report is invalid." }
  }
  const rawDevices = record.devices as Record<string, unknown>
  const cameras = rawDevices.cameras === null || rawDevices.cameras === undefined ? null : boundedNumber(rawDevices.cameras, 0, 32, true)
  const microphones = rawDevices.microphones === null || rawDevices.microphones === undefined ? null : boundedNumber(rawDevices.microphones, 0, 32, true)

  if (typeof record.platformAuthenticatorAvailable !== "boolean") {
    return { ok: false, error: "Platform authenticator capability must be a boolean." }
  }

  const report: DeviceInspectionReport = {
    platform: record.platform as InspectionPlatform,
    model: model.ok ? model.value : "",
    manufacturer: manufacturer.ok ? manufacturer.value : "",
    osVersion: osVersion.ok ? osVersion.value : "",
    browser: browser.ok ? browser.value : "",
    userAgent: userAgent.ok ? userAgent.value : "",
    standalone: record.standalone,
    secureContext: record.secureContext,
    storage,
    memory,
    display,
    network,
    permissions,
    apis,
    devices: { cameras, microphones },
    platformAuthenticatorAvailable: record.platformAuthenticatorAvailable,
  }
  if (JSON.stringify(report).length > 4_096) return { ok: false, error: "Inspection report is too large." }
  return { ok: true, value: report }
}

/* ------------------------------------------------------------ browser probe */

const KNOWN_MANUFACTURERS: Array<[RegExp, string]> = [
  [/itel/i, "itel"],
  [/tecno/i, "TECNO"],
  [/infinix/i, "Infinix"],
  [/samsung|sm-/i, "Samsung"],
  [/pixel/i, "Google"],
  [/redmi|poco|xiaomi|\bmi\b/i, "Xiaomi"],
  [/\boppo\b|cph/i, "OPPO"],
  [/vivo|v\d{4}/i, "vivo"],
  [/oneplus/i, "OnePlus"],
  [/motorola|\bmoto\b/i, "Motorola"],
  [/realme/i, "realme"],
  [/honor/i, "Honor"],
  [/huawei/i, "Huawei"],
  [/nothing/i, "Nothing"],
  [/nokia|hmd/i, "HMD"],
  [/sony/i, "Sony"],
]

function slice(value: unknown, max: number): string {
  return typeof value === "string" ? value.trim().slice(0, max) : ""
}

function manufacturerFromModel(model: string): string {
  for (const [pattern, label] of KNOWN_MANUFACTURERS) {
    if (pattern.test(model)) return label
  }
  return ""
}

type UserAgentDataLike = {
  mobile?: boolean
  brands?: Array<{ brand?: string; version?: string }>
  getHighEntropyValues?: (hints: string[]) => Promise<{
    model?: string
    platform?: string
    platformVersion?: string
    fullVersionList?: Array<{ brand?: string; version?: string }>
  }>
}

function detectBrowser(userAgent: string, brands: Array<{ brand?: string; version?: string }> | undefined): string {
  if (brands && brands.length > 0) {
    const preferred = ["Google Chrome", "Microsoft Edge", "Samsung Internet", "Android WebView", "Opera", "Chromium"]
    for (const name of preferred) {
      const match = brands.find((brand) => brand.brand === name)
      if (match?.version) return slice(`${name} ${match.version.split(".")[0]}`, 60)
    }
    const first = brands.find((brand) => brand.brand && !/not.?a.?brand/i.test(brand.brand))
    if (first?.brand) return slice(`${first.brand} ${first.version ?? ""}`.trim(), 60)
  }
  if (/CriOS\/([\d.]+)/.test(userAgent)) return `Chrome on iOS ${slice(/CriOS\/([\d.]+)/.exec(userAgent)?.[1] ?? "", 12)}`.trim()
  if (/FxiOS\/([\d.]+)/.test(userAgent)) return `Firefox on iOS ${slice(/FxiOS\/([\d.]+)/.exec(userAgent)?.[1] ?? "", 12)}`.trim()
  if (/EdgiOS\/([\d.]+)/.test(userAgent)) return `Edge on iOS ${slice(/EdgiOS\/([\d.]+)/.exec(userAgent)?.[1] ?? "", 12)}`.trim()
  if (/Version\/([\d.]+).*Safari/.test(userAgent)) return `Safari ${slice(/Version\/([\d.]+)/.exec(userAgent)?.[1] ?? "", 12)}`.trim()
  if (/Chrome\/([\d.]+)/.test(userAgent)) return `Chrome ${slice(/Chrome\/([\d.]+)/.exec(userAgent)?.[1] ?? "", 12)}`.trim()
  if (/Firefox\/([\d.]+)/.test(userAgent)) return `Firefox ${slice(/Firefox\/([\d.]+)/.exec(userAgent)?.[1] ?? "", 12)}`.trim()
  return ""
}

function detectPlatform(userAgent: string, maxTouchPoints: number): { platform: InspectionPlatform; model: string; manufacturer: string; osVersion: string } {
  const android = /Android\s+([\d.]+)/i.exec(userAgent)
  if (android) {
    const model = slice(/;\s*([^;)]+?)\s+Build\//.exec(userAgent)?.[1] ?? "", 80)
    return { platform: "android", model, manufacturer: manufacturerFromModel(model), osVersion: `Android ${slice(android[1], 20)}` }
  }
  if (/iPhone|iPad|iPod/i.test(userAgent) || (/Macintosh/i.test(userAgent) && maxTouchPoints > 1)) {
    const version = /OS\s+(\d+(?:_\d+)*)\s+like Mac OS X/i.exec(userAgent)?.[1]?.replaceAll("_", ".")
    const model = /iPad/i.test(userAgent) || (/Macintosh/i.test(userAgent) && maxTouchPoints > 1) ? "iPad" : /iPod/i.test(userAgent) ? "iPod touch" : "iPhone"
    return { platform: "ios", model, manufacturer: "Apple", osVersion: version ? `iOS ${slice(version, 20)}` : "iOS" }
  }
  return { platform: "other", model: "", manufacturer: "", osVersion: "" }
}

async function permissionState(name: string, fallback: InspectionPermissionState): Promise<InspectionPermissionState> {
  try {
    if (!navigator.permissions?.query) return "unsupported"
    const status = await navigator.permissions.query({ name: name as PermissionName })
    return status.state === "granted" ? "granted" : status.state === "denied" ? "denied" : "prompt"
  } catch {
    return fallback === "unsupported" ? "unsupported" : "prompt"
  }
}

/** Runs on the physical device. Never prompts for permission; only reports current state. */
export async function inspectDevice(): Promise<DeviceInspectionReport> {
  const userAgent = slice(navigator.userAgent, 300)
  const maxTouchPoints = typeof navigator.maxTouchPoints === "number" ? navigator.maxTouchPoints : 0
  const base = detectPlatform(userAgent, maxTouchPoints)
  let model = base.model
  let osVersion = base.osVersion
  let browser = ""
  let brands: Array<{ brand?: string; version?: string }> | undefined

  try {
    const uaData = (navigator as Navigator & { userAgentData?: UserAgentDataLike }).userAgentData
    if (uaData) {
      brands = uaData.brands
      const high = uaData.getHighEntropyValues ? await uaData.getHighEntropyValues(["model", "platform", "platformVersion", "fullVersionList"]).catch(() => null) : null
      if (high?.model) model = slice(high.model, 80)
      if (high?.fullVersionList) brands = high.fullVersionList
      if (high?.platform === "Android" && high.platformVersion) osVersion = `Android ${slice(high.platformVersion, 20)}`
    }
  } catch {
    // High-entropy client hints are optional; fall back to what the UA exposes.
  }
  browser = detectBrowser(userAgent, brands)

  let storage: DeviceInspectionReport["storage"] = null
  try {
    if (navigator.storage?.estimate) {
      const estimate = await navigator.storage.estimate()
      const quota = Number(estimate.quota)
      const usage = Number(estimate.usage)
      if (Number.isFinite(quota) && quota > 0) {
        const quotaMb = Math.min(1_000_000_000, Math.round(quota / 1_048_576))
        const usageMb = Math.min(1_000_000_000, Math.round((Number.isFinite(usage) ? usage : 0) / 1_048_576))
        let persisted: boolean | null = null
        if (navigator.storage.persisted) persisted = await navigator.storage.persisted().catch(() => false)
        storage = { quotaMb, usageMb, availableMb: Math.max(0, quotaMb - usageMb), persisted }
      }
    }
  } catch {
    storage = null
  }

  const deviceNavigator = navigator as Navigator & { deviceMemory?: number; standalone?: boolean; connection?: { type?: string; effectiveType?: string; downlink?: number; rtt?: number; saveData?: boolean } }
  const connection = deviceNavigator.connection

  let cameras: number | null = null
  let microphones: number | null = null
  try {
    if (navigator.mediaDevices?.enumerateDevices) {
      const list = await navigator.mediaDevices.enumerateDevices()
      cameras = list.filter((device) => device.kind === "videoinput").length
      microphones = list.filter((device) => device.kind === "audioinput").length
    }
  } catch {
    cameras = null
    microphones = null
  }

  let platformAuthenticatorAvailable = false
  try {
    const credential = (window as Window & { PublicKeyCredential?: { isUserVerifyingPlatformAuthenticatorAvailable?: () => Promise<boolean> } }).PublicKeyCredential
    if (credential?.isUserVerifyingPlatformAuthenticatorAvailable) {
      platformAuthenticatorAvailable = await credential.isUserVerifyingPlatformAuthenticatorAvailable()
    }
  } catch {
    platformAuthenticatorAvailable = false
  }

  const notificationPermission: InspectionPermissionState = typeof Notification === "undefined"
    ? "unsupported"
    : Notification.permission === "granted" ? "granted" : Notification.permission === "denied" ? "denied" : "prompt"
  const [microphone, camera, geolocation] = await Promise.all([
    permissionState("microphone", "unsupported"),
    permissionState("camera", "unsupported"),
    permissionState("geolocation", "unsupported"),
  ])

  const supported = (value: unknown) => Boolean(value)
  const speech = window as Window & { SpeechRecognition?: unknown; webkitSpeechRecognition?: unknown }

  return {
    platform: base.platform,
    model,
    manufacturer: base.platform === "ios" ? "Apple" : manufacturerFromModel(model),
    osVersion,
    browser,
    userAgent,
    standalone: Boolean(window.matchMedia?.("(display-mode: standalone)").matches || deviceNavigator.standalone === true),
    secureContext: Boolean(window.isSecureContext),
    storage,
    memory: {
      deviceMemoryGb: typeof deviceNavigator.deviceMemory === "number" ? deviceNavigator.deviceMemory : null,
      hardwareConcurrency: typeof navigator.hardwareConcurrency === "number" ? navigator.hardwareConcurrency : null,
    },
    display: {
      widthPx: Math.trunc(window.screen?.width ?? 0),
      heightPx: Math.trunc(window.screen?.height ?? 0),
      pixelRatio: Math.round((window.devicePixelRatio || 1) * 100) / 100,
      colorDepth: Math.trunc(window.screen?.colorDepth ?? 0),
      touchPoints: maxTouchPoints,
    },
    network: {
      type: connection?.type === "wifi" || connection?.type === "cellular" || connection?.type === "ethernet" ? connection.type : "unknown",
      effectiveType: connection?.effectiveType ?? "unknown",
      downlinkMbps: typeof connection?.downlink === "number" && Number.isFinite(connection.downlink) ? Math.round(connection.downlink * 100) / 100 : null,
      rttMs: typeof connection?.rtt === "number" && Number.isFinite(connection.rtt) ? Math.trunc(connection.rtt) : null,
      saveData: typeof connection?.saveData === "boolean" ? connection.saveData : null,
      online: navigator.onLine !== false,
    },
    permissions: { microphone, camera, notifications: notificationPermission, geolocation },
    apis: {
      getUserMedia: supported(navigator.mediaDevices?.getUserMedia),
      enumerateDevices: supported(navigator.mediaDevices?.enumerateDevices),
      speechRecognition: supported(speech.SpeechRecognition || speech.webkitSpeechRecognition),
      notification: supported(typeof Notification !== "undefined"),
      serviceWorker: supported("serviceWorker" in navigator),
      pushManager: supported("PushManager" in window),
      platformAuthenticator: platformAuthenticatorAvailable,
      bluetooth: supported("bluetooth" in navigator),
      nfc: supported("NDEFReader" in window),
      vibration: supported(typeof navigator.vibrate === "function"),
      wakeLock: supported("wakeLock" in navigator),
      share: supported(typeof navigator.share === "function"),
      indexedDb: supported(typeof indexedDB !== "undefined"),
      webCrypto: supported(Boolean(globalThis.crypto?.subtle)),
      screenOrientation: supported(window.screen?.orientation !== undefined),
    },
    devices: { cameras, microphones },
    platformAuthenticatorAvailable,
  }
}
