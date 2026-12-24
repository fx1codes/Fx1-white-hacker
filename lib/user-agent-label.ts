/** Produces a short, human-readable label for a remembered browser session. */
export function describeUserAgent(userAgent: string | null | undefined): string {
  const value = (userAgent ?? "").slice(0, 400)
  const browser =
    /Edg\//.test(value) ? "Edge" :
    /OPR\/|Opera/.test(value) ? "Opera" :
    /Firefox\//.test(value) ? "Firefox" :
    /Chrome\//.test(value) ? "Chrome" :
    /Safari\//.test(value) ? "Safari" :
    null
  const platform =
    /iPhone|iPad|iPod/.test(value) ? "iOS" :
    /Android/.test(value) ? "Android" :
    /Windows/.test(value) ? "Windows" :
    /Mac OS X|Macintosh/.test(value) ? "macOS" :
    /Linux/.test(value) ? "Linux" :
    null
  if (browser && platform) return `${browser} on ${platform}`
  if (browser) return browser
  if (platform) return platform
  return "Remembered browser"
}
