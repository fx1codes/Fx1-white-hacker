export const CSP_NONCE_HEADER = "x-nonce"
export const CSP_HEADER = "Content-Security-Policy"

export const CSP_IMAGE_ORIGIN = "https://hebbkx1anhila5yf.public.blob.vercel-storage.com"

const NONCE_PATTERN = /^[A-Za-z0-9+/=_-]{16,128}$/

/** A fresh unguessable nonce for one HTTP response. */
export function createCspNonce(): string {
  return Buffer.from(crypto.randomUUID()).toString("base64")
}

export type CspEnvironment = {
  development: boolean
}

/**
 * Production enforcement policy uses a per-request nonce for scripts and styles
 * with 'strict-dynamic' and no 'unsafe-inline'. React's development overlay
 * requires 'unsafe-eval' (and Next.js development injects inline styles), so
 * those allowances exist only when NODE_ENV=development.
 */
export function buildContentSecurityPolicy(nonce: string, environment: CspEnvironment): string {
  if (!NONCE_PATTERN.test(nonce)) throw new Error("A valid CSP nonce is required.")
  const directives = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${environment.development ? " 'unsafe-eval'" : ""}`,
    environment.development ? "style-src 'self' 'unsafe-inline'" : `style-src 'self' 'nonce-${nonce}'`,
    `img-src 'self' data: blob: ${CSP_IMAGE_ORIGIN}`,
    "font-src 'self' data:",
    environment.development
      ? "connect-src 'self' ws: wss: https://va.vercel-scripts.com"
      : "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'self'",
    ...(environment.development ? [] : ["upgrade-insecure-requests"]),
  ]
  return directives.join("; ")
}
