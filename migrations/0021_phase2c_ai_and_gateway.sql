-- Phase 2C: Cloudflare AI, AI Gateway Profiles, Encrypted Provider Credentials, and Validated AI Workflow Proposals

CREATE TABLE IF NOT EXISTS ai_provider_credentials (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  gateway_id TEXT,
  provider TEXT NOT NULL,
  label TEXT NOT NULL,
  auth_method TEXT NOT NULL DEFAULT 'api_key',
  base_url TEXT,
  encrypted_secret TEXT NOT NULL,
  secret_iv TEXT NOT NULL,
  key_version TEXT NOT NULL DEFAULT 'v1',
  last_verified_at TEXT,
  last_verify_status TEXT NOT NULL CHECK (
    last_verify_status IN ('verified', 'failed', 'unverified', 'unsupported')
  ) DEFAULT 'unverified',
  last_verify_message TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, cloudflare_account_id, provider, label)
);

CREATE INDEX IF NOT EXISTS idx_ai_provider_creds_org_acct
  ON ai_provider_credentials(organization_id, cloudflare_account_id, provider);

CREATE TABLE IF NOT EXISTS ai_gateway_profiles (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  gateway_id TEXT NOT NULL,
  desired_config_json TEXT NOT NULL DEFAULT '{}',
  applied_config_json TEXT,
  sync_status TEXT NOT NULL CHECK (
    sync_status IN ('saved_only', 'applied', 'drift', 'error')
  ) DEFAULT 'saved_only',
  last_applied_at TEXT,
  last_verified_at TEXT,
  last_error TEXT,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, cloudflare_account_id, gateway_id)
);

CREATE INDEX IF NOT EXISTS idx_ai_gateway_profiles_org_acct
  ON ai_gateway_profiles(organization_id, cloudflare_account_id, gateway_id);

CREATE TABLE IF NOT EXISTS ai_proposed_changes (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  domain TEXT NOT NULL CHECK (
    domain IN ('dns', 'proxy', 'security', 'worker', 'deployment', 'ai_gateway')
  ),
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  action_type TEXT NOT NULL,
  target_json TEXT NOT NULL DEFAULT '{}',
  proposal_json TEXT NOT NULL DEFAULT '{}',
  validation_status TEXT NOT NULL CHECK (
    validation_status IN ('valid', 'invalid')
  ),
  validation_errors_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL CHECK (
    status IN ('proposed', 'executed', 'rejected', 'failed')
  ) DEFAULT 'proposed',
  executed_result_json TEXT,
  created_at TEXT NOT NULL,
  confirmed_at TEXT,
  executed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_ai_proposed_changes_org_time
  ON ai_proposed_changes(organization_id, created_at DESC);
