const HOST_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$/i
const IPV4_PATTERN = /^(?:\d{1,3}\.){3}\d{1,3}$/

export function normalizePublicHostname(value: string): string | null {
  const hostname = value.trim().toLowerCase().replace(/\.$/, "")
  if (IPV4_PATTERN.test(hostname) || hostname.includes(":")) return null
  if (!HOST_PATTERN.test(hostname)) return null
  if (hostname === "localhost" || hostname.endsWith(".localhost")) return null
  return hostname
}
