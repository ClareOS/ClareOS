-- Migration 0014: Central ClareOS Auth Broker Integration
-- Stores installation registration, verification challenge tokens, ephemeral broker OAuth
-- transaction bindings, pending multi-account selections, and additive broker metadata on
-- cloudflare_accounts while preserving ClareOS as local identity/session/RBAC authority.

CREATE TABLE IF NOT EXISTS broker_installations (
  id TEXT PRIMARY KEY,
  installation_id TEXT NOT NULL UNIQUE,
  origin TEXT NOT NULL,
  callback_url TEXT NOT NULL,
  broker_base_url TEXT NOT NULL,
  domain TEXT NOT NULL,
  label TEXT,
  status TEXT NOT NULL CHECK (status IN ('unregistered', 'pending_verification', 'verified', 'revoked', 'migrated')) DEFAULT 'pending_verification',
  verification_method TEXT CHECK (verification_method IN ('http_well_known', 'dns_txt')),
  installation_secret_encrypted TEXT NOT NULL,
  installation_secret_iv TEXT NOT NULL,
  key_version TEXT NOT NULL DEFAULT 'v1',
  verification_token_encrypted TEXT,
  verification_token_iv TEXT,
  challenge_expires_at TEXT,
  verified_at TEXT,
  last_secret_rotated_at TEXT,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_broker_installations_status ON broker_installations(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS broker_oauth_states (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  installation_id TEXT NOT NULL,
  state_hash TEXT NOT NULL UNIQUE,
  nonce_encrypted TEXT NOT NULL,
  nonce_iv TEXT NOT NULL,
  code_verifier_encrypted TEXT NOT NULL,
  code_verifier_iv TEXT NOT NULL,
  key_version TEXT NOT NULL DEFAULT 'v1',
  browser_binding_hash TEXT NOT NULL,
  callback_url TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('connect_account', 'reconnect', 'upgrade_scopes')),
  authorization_mode TEXT NOT NULL CHECK (authorization_mode IN ('connect_account', 'reconnect', 'upgrade_scopes')),
  target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
  requested_scopes_json TEXT NOT NULL DEFAULT '[]',
  requested_capabilities_json TEXT NOT NULL DEFAULT '[]',
  confirm_high_risk INTEGER NOT NULL DEFAULT 0,
  select_accounts INTEGER NOT NULL DEFAULT 0,
  redirect_after TEXT,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_broker_oauth_states_expires ON broker_oauth_states(expires_at, consumed_at);
CREATE INDEX IF NOT EXISTS idx_broker_oauth_states_org ON broker_oauth_states(organization_id, created_at DESC);

CREATE TABLE IF NOT EXISTS broker_oauth_pending (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  installation_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  purpose TEXT NOT NULL CHECK (purpose IN ('connect_account', 'reconnect', 'upgrade_scopes')),
  authorization_mode TEXT NOT NULL CHECK (authorization_mode IN ('connect_account', 'reconnect', 'upgrade_scopes')),
  target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
  cloudflare_sub TEXT NOT NULL,
  email TEXT,
  name TEXT,
  two_factor_enabled INTEGER NOT NULL DEFAULT 0,
  requested_scopes_json TEXT NOT NULL DEFAULT '[]',
  requested_capabilities_json TEXT NOT NULL DEFAULT '[]',
  granted_scopes_json TEXT NOT NULL DEFAULT '[]',
  missing_scopes_json TEXT NOT NULL DEFAULT '[]',
  scope_grant_status TEXT NOT NULL CHECK (scope_grant_status IN ('full', 'partial', 'unknown_omitted')) DEFAULT 'partial',
  encrypted_access_token TEXT NOT NULL,
  access_token_iv TEXT NOT NULL,
  encrypted_refresh_token TEXT,
  refresh_token_iv TEXT,
  key_version TEXT NOT NULL DEFAULT 'v1',
  token_expires_at TEXT,
  accounts_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_broker_oauth_pending_org ON broker_oauth_pending(organization_id, expires_at);

ALTER TABLE cloudflare_accounts ADD COLUMN connection_origin TEXT NOT NULL DEFAULT 'direct';
ALTER TABLE cloudflare_accounts ADD COLUMN broker_installation_id TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN cloudflare_sub TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN requested_scopes_json TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN missing_scopes_json TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN requested_capabilities_json TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN granted_capabilities_json TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN scope_grant_status TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN upstream_revocation_status TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN upstream_revoked_at TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN upstream_revocation_error TEXT;

UPDATE cloudflare_accounts SET connection_origin = 'api_token' WHERE auth_type = 'api_token';
