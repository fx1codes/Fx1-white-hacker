export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = "ApiError"
    this.status = status
  }
}

export async function apiFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    cache: "no-store",
    credentials: "same-origin",
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  })
  const payload: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    const record = payload && typeof payload === "object" ? payload as Record<string, unknown> : null
    const message = typeof record?.error === "string"
      ? record.error
      : typeof record?.detail === "string"
        ? record.detail
        : `Request failed (HTTP ${response.status}).`
    throw new ApiError(message, response.status)
  }
  return payload as T
}

export const swrFetcher = <T,>(url: string) => apiFetch<T>(url)
