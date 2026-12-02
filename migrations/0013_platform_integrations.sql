-- Phase 10 / Platform Integrations:
-- Magic-link & Email OTP tokens, Cloudflare OAuth pending multi-account selection & permission probes,
-- Cloudflare Access Zero Trust organization config, Turnstile single-use replay guard,
-- managed Cloudflare resource catalog, and Deployment Center provisioning runs.

CREATE TABLE IF NOT EXISTS auth_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('magic_link', 'email_otp')),
  token_hash TEXT NOT NULL UNIQUE,
  otp_hash TEXT,
  organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  ip_address TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_email ON auth_tokens(email, purpose, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_expires ON auth_tokens(expires_at, consumed_at);

ALTER TABLE cloudflare_accounts ADD COLUMN oauth_redirect_uri TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN granted_scopes_json TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN permission_probe_json TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN last_permission_check_at TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN selected_accounts_json TEXT;

CREATE TABLE IF NOT EXISTS cloudflare_oauth_pending (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  encrypted_access_token TEXT NOT NULL,
  access_token_iv TEXT NOT NULL,
  encrypted_refresh_token TEXT,
  refresh_token_iv TEXT,
  key_version TEXT NOT NULL DEFAULT 'v1',
  token_expires_at TEXT,
  scopes TEXT NOT NULL,
  oauth_redirect_uri TEXT,
  subject_email TEXT,
  accounts_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cf_oauth_pending_org ON cloudflare_oauth_pending(organization_id, expires_at);

CREATE TABLE IF NOT EXISTS cloudflare_resources (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  resource_name TEXT NOT NULL,
  environment_name TEXT NOT NULL DEFAULT 'production',
  managed_by_clareos INTEGER NOT NULL DEFAULT 1,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, cloudflare_account_id, resource_type, resource_id)
);
CREATE INDEX IF NOT EXISTS idx_cf_resources_org_acct ON cloudflare_resources(organization_id, cloudflare_account_id, resource_type);

CREATE TABLE IF NOT EXISTS cloudflare_access_configs (
  organization_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 0,
  team_domain TEXT,
  audience_tag TEXT,
  allowed_idp_ids_json TEXT NOT NULL DEFAULT '[]',
  auto_provision_role TEXT NOT NULL DEFAULT 'viewer',
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS turnstile_used_tokens (
  token_hash TEXT PRIMARY KEY,
  action TEXT,
  hostname TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_turnstile_used_expires ON turnstile_used_tokens(expires_at);

CREATE TABLE IF NOT EXISTS deployment_provisioning_runs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  environment_name TEXT NOT NULL DEFAULT 'production',
  plan_json TEXT NOT NULL DEFAULT '{}',
  results_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL CHECK (status IN ('planned', 'running', 'completed', 'failed')) DEFAULT 'planned',
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_deploy_prov_runs_org ON deployment_provisioning_runs(organization_id, project_id, created_at DESC);
