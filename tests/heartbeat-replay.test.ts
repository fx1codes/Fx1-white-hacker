import test from "node:test"
import assert from "node:assert/strict"
import {
  consumeSignedHeartbeatTimestamp,
  isNewerHeartbeatTimestamp,
  parseSignedHeartbeatTimestamp,
  type ReplayQueryClient,
} from "../lib/heartbeat-replay.ts"

type SqliteStatement = {
  all(...parameters: unknown[]): unknown[]
  run(...parameters: unknown[]): unknown
}

type SqliteDatabase = {
  exec(sql: string): void
  prepare(sql: string): SqliteStatement
  close(): void
}

function createReplayDatabase(): {
  client: ReplayQueryClient
  lastFor(deviceId: string): number | null
  close(): void
} {
  const builtin = (process as unknown as { getBuiltinModule?: (id: string) => unknown }).getBuiltinModule
  const sqlite = builtin?.("node:sqlite") as { DatabaseSync: new (filename: string) => SqliteDatabase } | undefined
  assert.ok(sqlite, "node:sqlite must be available")
  const database = new sqlite.DatabaseSync(":memory:")
  database.exec(`
    CREATE TABLE fx1_device_heartbeat_replay (
      device_id TEXT PRIMARY KEY,
      owner_email TEXT NOT NULL,
      last_timestamp_ms INTEGER NOT NULL,
      updated_at TEXT NOT NULL
    )
  `)
  const client: ReplayQueryClient = {
    async query(statement: string, parameters: unknown[] = []) {
      const prepared = database.prepare(statement.replace(/\$(\d+)/g, "?"))
      return prepared.all(...parameters)
    },
  }
  return {
    client,
    lastFor(deviceId: string) {
      const rows = database
        .prepare("SELECT last_timestamp_ms FROM fx1_device_heartbeat_replay WHERE device_id = ?")
        .all(deviceId) as Array<{ last_timestamp_ms: number }>
      return rows.length > 0 ? Number(rows[0].last_timestamp_ms) : null
    },
    close() {
      database.close()
    },
  }
}

test("signed heartbeat timestamps parse only as 13-digit millisecond epochs", () => {
  assert.equal(parseSignedHeartbeatTimestamp("1700000000000"), 1700000000000)
  assert.equal(parseSignedHeartbeatTimestamp(" 1700000000000 "), 1700000000000)
  for (const invalid of [null, undefined, "", "  ", "170000000000", "17000000000000", "17000000000a0", 1700000000000]) {
    assert.equal(parseSignedHeartbeatTimestamp(invalid), null)
  }
})

test("only strictly increasing timestamps are newer than the stored value", () => {
  assert.equal(isNewerHeartbeatTimestamp(null, 100), true)
  assert.equal(isNewerHeartbeatTimestamp(100, 101), true)
  assert.equal(isNewerHeartbeatTimestamp(100, 100), false)
  assert.equal(isNewerHeartbeatTimestamp(100, 99), false)
})

test("the replay guard rejects repeated and non-increasing timestamps with device/account isolation", async () => {
  const database = createReplayDatabase()
  try {
    const deviceA = "11111111-1111-4111-8111-111111111111"
    const deviceB = "22222222-2222-4222-8222-222222222222"
    const ownerA = "owner-a@example.test"
    const ownerB = "owner-b@example.test"

    assert.equal(await consumeSignedHeartbeatTimestamp(database.client, { deviceId: deviceA, ownerEmail: ownerA, timestampMs: 1_700_000_000_001 }), true)
    assert.equal(await consumeSignedHeartbeatTimestamp(database.client, { deviceId: deviceA, ownerEmail: ownerA, timestampMs: 1_700_000_000_001 }), false)
    assert.equal(await consumeSignedHeartbeatTimestamp(database.client, { deviceId: deviceA, ownerEmail: ownerA, timestampMs: 1_700_000_000_000 }), false)
    assert.equal(database.lastFor(deviceA), 1_700_000_000_001)

    assert.equal(await consumeSignedHeartbeatTimestamp(database.client, { deviceId: deviceA, ownerEmail: ownerA, timestampMs: 1_700_000_000_002 }), true)
    assert.equal(database.lastFor(deviceA), 1_700_000_000_002)

    // Another device of the same account has its own independent replay floor.
    assert.equal(await consumeSignedHeartbeatTimestamp(database.client, { deviceId: deviceB, ownerEmail: ownerA, timestampMs: 1 }), true)
    assert.equal(database.lastFor(deviceB), 1)

    // A different account can never advance or overwrite another account's device guard.
    assert.equal(await consumeSignedHeartbeatTimestamp(database.client, { deviceId: deviceA, ownerEmail: ownerB, timestampMs: 1_900_000_000_000 }), false)
    assert.equal(database.lastFor(deviceA), 1_700_000_000_002)
  } finally {
    database.close()
  }
})

test("concurrent identical signed timestamps admit exactly one heartbeat", async () => {
  const database = createReplayDatabase()
  try {
    const deviceId = "33333333-3333-4333-8333-333333333333"
    const input = { deviceId, ownerEmail: "owner@example.test", timestampMs: 1_700_000_000_500 }
    const results = await Promise.all([
      consumeSignedHeartbeatTimestamp(database.client, input),
      consumeSignedHeartbeatTimestamp(database.client, input),
      consumeSignedHeartbeatTimestamp(database.client, input),
    ])
    assert.equal(results.filter(Boolean).length, 1)
    assert.equal(database.lastFor(deviceId), 1_700_000_000_500)
  } finally {
    database.close()
  }
})
