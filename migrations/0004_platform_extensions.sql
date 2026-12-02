-- FlareOS Platform Extensions: Git Auto-Deploy, Canary Rollouts, Edge Gateway Policies, Live Tail & Alert Webhooks

ALTER TABLE worker_proxy_mappings ADD COLUMN gateway_policy_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE worker_proxy_mappings ADD COLUMN jwt_secret_encrypted TEXT;
ALTER TABLE worker_proxy_mappings ADD COLUMN jwt_secret_iv TEXT;

CREATE TABLE IF NOT EXISTS project_git_triggers (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  provider TEXT NOT NULL DEFAULT 'github',
  repo_full_name TEXT NOT NULL,
  branch_pattern TEXT NOT NULL DEFAULT 'main',
  environment_name TEXT NOT NULL DEFAULT 'production',
  deploy_mode TEXT NOT NULL CHECK (deploy_mode IN ('create-new', 'update-existing')) DEFAULT 'update-existing',
  target_account_ids_json TEXT NOT NULL DEFAULT '[]',
  script_name_override TEXT,
  webhook_token TEXT NOT NULL UNIQUE,
  encrypted_webhook_secret TEXT NOT NULL,
  webhook_secret_iv TEXT NOT NULL,
  key_version TEXT NOT NULL DEFAULT 'v1',
  enabled INTEGER NOT NULL DEFAULT 1,
  last_triggered_at TEXT,
  last_commit_sha TEXT,
  last_batch_id TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_git_triggers_org ON project_git_triggers(organization_id);
CREATE INDEX IF NOT EXISTS idx_git_triggers_project ON project_git_triggers(project_id);
CREATE INDEX IF NOT EXISTS idx_git_triggers_token ON project_git_triggers(webhook_token);

CREATE TABLE IF NOT EXISTS git_webhook_deliveries (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  trigger_id TEXT NOT NULL REFERENCES project_git_triggers(id) ON DELETE CASCADE,
  delivery_id TEXT,
  event_type TEXT NOT NULL,
  branch TEXT,
  commit_sha TEXT,
  commit_message TEXT,
  pusher TEXT,
  status TEXT NOT NULL CHECK (status IN ('triggered', 'ignored', 'rejected', 'failed')),
  batch_id TEXT,
  error_message TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_git_deliveries_trigger ON git_webhook_deliveries(trigger_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_git_deliveries_org ON git_webhook_deliveries(organization_id, created_at DESC);

CREATE TABLE IF NOT EXISTS worker_canary_rollouts (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  script_name TEXT NOT NULL,
  stable_version_id TEXT NOT NULL,
  canary_version_id TEXT NOT NULL,
  canary_percentage INTEGER NOT NULL DEFAULT 10,
  status TEXT NOT NULL CHECK (status IN ('active', 'promoted', 'rolled_back', 'failed')) DEFAULT 'active',
  auto_rollback_enabled INTEGER NOT NULL DEFAULT 1,
  error_threshold_percent REAL NOT NULL DEFAULT 5.0,
  linked_proxy_mapping_id TEXT REFERENCES worker_proxy_mappings(id) ON DELETE SET NULL,
  cf_deployment_id TEXT,
  last_evaluated_at TEXT,
  rollback_reason TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_canary_org ON worker_canary_rollouts(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_canary_account ON worker_canary_rollouts(cloudflare_account_id, script_name);

CREATE TABLE IF NOT EXISTS alert_webhooks (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('slack', 'discord', 'webhook')),
  target_url TEXT NOT NULL,
  encrypted_signing_secret TEXT,
  signing_secret_iv TEXT,
  key_version TEXT NOT NULL DEFAULT 'v1',
  events_json TEXT NOT NULL DEFAULT '[]',
  enabled INTEGER NOT NULL DEFAULT 1,
  last_triggered_at TEXT,
  last_status_code INTEGER,
  last_error TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_webhooks_org ON alert_webhooks(organization_id);

CREATE TABLE IF NOT EXISTS alert_deliveries (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  webhook_id TEXT NOT NULL REFERENCES alert_webhooks(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  title TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('sent', 'failed')),
  http_status INTEGER,
  error_message TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_deliveries_org ON alert_deliveries(organization_id, created_at DESC);

CREATE TABLE IF NOT EXISTS worker_tail_sessions (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  script_name TEXT NOT NULL,
  cf_tail_id TEXT NOT NULL,
  tail_url TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'closed', 'expired')) DEFAULT 'active',
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tail_sessions_org ON worker_tail_sessions(organization_id, created_at DESC);
