const PROOF_TIMESTAMP_PATTERN = /^\d{13}$/

export type ReplayQueryClient = {
  query(statement: string, parameters?: unknown[]): Promise<unknown>
}

/** Parses the millisecond timestamp carried by a signed heartbeat proof. */
export function parseSignedHeartbeatTimestamp(value: unknown): number | null {
  if (typeof value !== "string") return null
  const trimmed = value.trim()
  if (!PROOF_TIMESTAMP_PATTERN.test(trimmed)) return null
  const parsed = Number(trimmed)
  return Number.isSafeInteger(parsed) ? parsed : null
}

/** Signed heartbeat timestamps must strictly increase for one device. */
export function isNewerHeartbeatTimestamp(lastAcceptedMs: number | null, incomingMs: number): boolean {
  return lastAcceptedMs === null || incomingMs > lastAcceptedMs
}

/**
 * Atomically records a signed heartbeat timestamp for one device.
 *
 * The conditional upsert is the replay guard: PostgreSQL locks the primary-key
 * row, so two concurrent requests carrying the same timestamp can never both
 * succeed. A timestamp that is repeated or lower than the stored value updates
 * no row and returns false. The owner_email predicate keeps the guard isolated
 * to the authenticated account that owns the device record.
 */
export async function consumeSignedHeartbeatTimestamp(
  client: ReplayQueryClient,
  input: { deviceId: string; ownerEmail: string; timestampMs: number },
): Promise<boolean> {
  const rows = await client.query(
    `INSERT INTO fx1_device_heartbeat_replay (device_id, owner_email, last_timestamp_ms, updated_at)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (device_id) DO UPDATE
       SET last_timestamp_ms = EXCLUDED.last_timestamp_ms, updated_at = EXCLUDED.updated_at
       WHERE fx1_device_heartbeat_replay.owner_email = EXCLUDED.owner_email
         AND fx1_device_heartbeat_replay.last_timestamp_ms < EXCLUDED.last_timestamp_ms
     RETURNING last_timestamp_ms`,
    [input.deviceId, input.ownerEmail, input.timestampMs, new Date().toISOString()],
  )
  return Array.isArray(rows) && rows.length === 1
}
