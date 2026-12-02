-- Phase 2B: Security Center Turnstile Configuration & Verified Zero Trust Access App States

CREATE TABLE IF NOT EXISTS cloudflare_turnstile_configs (
  organization_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 0,
  site_key TEXT NOT NULL DEFAULT '',
  encrypted_secret_key TEXT,
  secret_key_iv TEXT,
  key_version TEXT NOT NULL DEFAULT 'v1',
  allowed_hostnames_json TEXT NOT NULL DEFAULT '[]',
  enforce_on_login INTEGER NOT NULL DEFAULT 0,
  enforce_on_register INTEGER NOT NULL DEFAULT 0,
  last_verified_at TEXT,
  last_verify_status TEXT,
  last_verify_message TEXT,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_turnstile_configs_enabled ON cloudflare_turnstile_configs(enabled);

CREATE TABLE IF NOT EXISTS cloudflare_access_app_states (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  cf_app_id TEXT NOT NULL,
  app_name TEXT NOT NULL DEFAULT '',
  app_domain TEXT NOT NULL DEFAULT '',
  verification_status TEXT NOT NULL CHECK (
    verification_status IN ('protected', 'partially_configured', 'not_configured', 'configuration_error', 'unavailable')
  ) DEFAULT 'not_configured',
  policy_count INTEGER NOT NULL DEFAULT 0,
  issues_json TEXT NOT NULL DEFAULT '[]',
  last_verified_at TEXT,
  verified_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, cloudflare_account_id, cf_app_id)
);

CREATE INDEX IF NOT EXISTS idx_access_app_states_org ON cloudflare_access_app_states(organization_id, cloudflare_account_id);
