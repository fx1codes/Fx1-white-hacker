const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

/**
 * The owner email must be supplied explicitly. There is no built-in default,
 * so an unconfigured deployment fails closed instead of authenticating a
 * well-known address.
 */
export function configuredAdminEmail(): string | null {
  const value = process.env.FX1_ADMIN_EMAIL?.trim().toLowerCase()
  if (!value || value.length > 254 || !EMAIL_PATTERN.test(value)) return null
  return value
}
