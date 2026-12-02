-- Migration 0015: Central Broker Hardening, Staged Secret Rotation, Refresh Locking & Ownership Metadata
-- Adds deployment-installation audit ownership, staged secret rotation/recovery state,
-- concurrent OAuth token refresh leasing, and lookup indexes.

ALTER TABLE broker_installations ADD COLUMN organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL;
ALTER TABLE broker_installations ADD COLUMN previous_installation_secret_encrypted TEXT;
ALTER TABLE broker_installations ADD COLUMN previous_installation_secret_iv TEXT;
ALTER TABLE broker_installations ADD COLUMN pending_installation_secret_encrypted TEXT;
ALTER TABLE broker_installations ADD COLUMN pending_installation_secret_iv TEXT;
ALTER TABLE broker_installations ADD COLUMN rotation_state TEXT NOT NULL DEFAULT 'idle';
ALTER TABLE broker_installations ADD COLUMN rotation_started_at TEXT;
ALTER TABLE broker_installations ADD COLUMN rotation_lock_id TEXT;
ALTER TABLE broker_installations ADD COLUMN rotation_lock_until TEXT;
ALTER TABLE broker_installations ADD COLUMN revoked_at TEXT;
ALTER TABLE broker_installations ADD COLUMN deactivated_by TEXT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE broker_installations ADD COLUMN deactivation_reason TEXT;

ALTER TABLE cloudflare_accounts ADD COLUMN refresh_lock_id TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN refresh_lock_until TEXT;

CREATE INDEX IF NOT EXISTS idx_broker_installations_origin ON broker_installations(origin, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_broker_oauth_states_inst ON broker_oauth_states(installation_id, consumed_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_broker_oauth_pending_inst ON broker_oauth_pending(installation_id, consumed_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_cf_accounts_broker_inst ON cloudflare_accounts(organization_id, broker_installation_id);
