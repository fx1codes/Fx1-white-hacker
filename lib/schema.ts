/**
 * Additive DDL for the WHITE HACKER workstation database (Neon Postgres).
 * Every statement is idempotent so the bootstrap can run on each cold start.
 * This database stores WHITE HACKER's own operational metadata only — governed
 * SHADOWCORE memory stays in SHADOWCORE's MIND database.
 */
export const WORKSTATION_SCHEMA: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS fx1_owner_sessions (
    session_id_hash TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    device_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    user_agent TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_owner_sessions_expiry_idx ON fx1_owner_sessions (expires_at)`,
  `CREATE INDEX IF NOT EXISTS fx1_owner_sessions_device_idx ON fx1_owner_sessions (device_id)`,
  `CREATE TABLE IF NOT EXISTS fx1_owner_login_throttle (
    account_key TEXT PRIMARY KEY,
    window_started_at BIGINT NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts >= 0)
  )`,
  `CREATE TABLE IF NOT EXISTS fx1_remembered_devices (
    id UUID PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    label TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    user_agent TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS fx1_owner_auth_events (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    email TEXT,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_owner_auth_events_created_idx ON fx1_owner_auth_events (created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS fx1_devices (
    id UUID PRIMARY KEY,
    owner_email TEXT NOT NULL,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    platform_detail TEXT,
    os_version TEXT,
    device_key TEXT NOT NULL UNIQUE,
    public_key TEXT,
    status TEXT NOT NULL,
    permission_profile TEXT NOT NULL DEFAULT 'none',
    authorization_source TEXT,
    heart_authorization TEXT NOT NULL DEFAULT 'not_requested',
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    paired_at TIMESTAMPTZ,
    authorized_at TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    notes TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_devices_owner_idx ON fx1_devices (owner_email, registered_at DESC)`,
  `CREATE TABLE IF NOT EXISTS fx1_device_pairing_challenges (
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES fx1_devices(id) ON DELETE CASCADE,
    owner_email TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_device_pairing_device_idx ON fx1_device_pairing_challenges (device_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS fx1_conversations (
    id UUID PRIMARY KEY,
    owner_email TEXT NOT NULL,
    title TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_conversations_owner_idx ON fx1_conversations (owner_email, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS fx1_messages (
    id UUID PRIMARY KEY,
    conversation_id UUID NOT NULL REFERENCES fx1_conversations(id) ON DELETE CASCADE,
    owner_email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    content TEXT NOT NULL,
    backend TEXT,
    provider TEXT,
    model TEXT,
    request_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_messages_conversation_idx ON fx1_messages (conversation_id, created_at ASC)`,
  `CREATE TABLE IF NOT EXISTS fx1_audit_events (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor TEXT NOT NULL,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_audit_events_created_idx ON fx1_audit_events (created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS fx1_shadowcore_probes (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    state TEXT NOT NULL,
    verify_state TEXT,
    status_state TEXT,
    learning_state TEXT,
    duration_ms INTEGER,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_shadowcore_probes_created_idx ON fx1_shadowcore_probes (created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS fx1_shadowcore_config (
    id TEXT PRIMARY KEY,
    encrypted_values TEXT NOT NULL,
    iv TEXT NOT NULL,
    auth_tag TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS fx1_preferences (
    owner_email TEXT PRIMARY KEY,
    preferences JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`,
  `CREATE TABLE IF NOT EXISTS fx1_shadowcore_revocations (
    id UUID PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    subject_type TEXT NOT NULL,
    session_ref TEXT,
    device_id TEXT,
    account_id TEXT,
    reason TEXT NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_attempt_at TIMESTAMPTZ,
    last_error TEXT,
    delivered_at TIMESTAMPTZ
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_shadowcore_revocations_status_idx ON fx1_shadowcore_revocations (status, created_at)`,

  /* Registered-device session credentials and companion telemetry (additive). */
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS device_token_hash TEXT`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS device_token_issued_at TIMESTAMPTZ`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS device_token_expires_at TIMESTAMPTZ`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS heartbeat_count INTEGER NOT NULL DEFAULT 0`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS companion_version TEXT`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS capabilities JSONB NOT NULL DEFAULT '{}'::jsonb`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS push_registered BOOLEAN NOT NULL DEFAULT FALSE`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS push_token TEXT`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS last_heartbeat JSONB`,
  `CREATE TABLE IF NOT EXISTS fx1_device_actions (
    id UUID PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES fx1_devices(id) ON DELETE CASCADE,
    owner_email TEXT NOT NULL,
    action_type TEXT NOT NULL,
    message TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    delivered_at TIMESTAMPTZ,
    responded_at TIMESTAMPTZ,
    result JSONB,
    created_by TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_device_actions_device_idx ON fx1_device_actions (device_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS fx1_device_actions_status_idx ON fx1_device_actions (status, expires_at)`,
  `ALTER TABLE fx1_device_actions ADD COLUMN IF NOT EXISTS probe TEXT`,

  /* Physical-device inspection reports and hardware-backed key storage (additive). */
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS inspection JSONB`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS inspection_reported_at TIMESTAMPTZ`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS key_storage TEXT NOT NULL DEFAULT 'unknown'`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS key_attestation JSONB`,
  `ALTER TABLE fx1_devices ADD COLUMN IF NOT EXISTS platform_verified_at TIMESTAMPTZ`,
  `CREATE TABLE IF NOT EXISTS fx1_device_inspections (
    id BIGSERIAL PRIMARY KEY,
    device_id UUID NOT NULL REFERENCES fx1_devices(id) ON DELETE CASCADE,
    owner_email TEXT NOT NULL,
    reported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    key_storage TEXT NOT NULL DEFAULT 'unknown',
    source TEXT NOT NULL DEFAULT 'heartbeat',
    inspection JSONB NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS fx1_device_inspections_device_idx ON fx1_device_inspections (device_id, reported_at DESC)`,

  /* Per-device replay guard for signed companion heartbeats (additive). */
  `CREATE TABLE IF NOT EXISTS fx1_device_heartbeat_replay (
    device_id UUID PRIMARY KEY REFERENCES fx1_devices(id) ON DELETE CASCADE,
    owner_email TEXT NOT NULL,
    last_timestamp_ms BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`,
]
