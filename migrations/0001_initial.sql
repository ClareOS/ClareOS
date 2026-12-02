-- Worker Manager D1 Schema (Migration 0001)
-- Enforces UUID keys, foreign key constraints, timestamps, indexes, and organization isolation.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  mfa_secret_encrypted TEXT,
  mfa_secret_iv TEXT,
  email_verified INTEGER NOT NULL DEFAULT 0,
  last_login_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  sync_interval_minutes INTEGER NOT NULL DEFAULT 15,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_organizations_slug ON organizations(slug);

CREATE TABLE IF NOT EXISTS organization_members (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('super_admin', 'org_admin', 'developer', 'viewer')),
  invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_org_members_org ON organization_members(organization_id);
CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  ip_address TEXT,
  user_agent TEXT,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS password_resets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_password_resets_hash ON password_resets(token_hash);

CREATE TABLE IF NOT EXISTS cloudflare_accounts (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  account_name TEXT NOT NULL,
  cf_account_id TEXT NOT NULL,
  cf_account_type TEXT,
  auth_type TEXT NOT NULL CHECK (auth_type IN ('api_token', 'oauth')),
  status TEXT NOT NULL CHECK (status IN ('connected', 'disconnected', 'error', 'expired', 'pending')) DEFAULT 'pending',
  status_message TEXT,
  encrypted_api_token TEXT,
  api_token_iv TEXT,
  encrypted_access_token TEXT,
  access_token_iv TEXT,
  encrypted_refresh_token TEXT,
  refresh_token_iv TEXT,
  key_version TEXT NOT NULL DEFAULT 'v1',
  token_expires_at TEXT,
  oauth_scopes TEXT,
  oauth_subject_email TEXT,
  permissions_json TEXT,
  last_verified_at TEXT,
  last_synced_at TEXT,
  sync_status TEXT DEFAULT 'idle',
  sync_error TEXT,
  worker_count INTEGER NOT NULL DEFAULT 0,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, cf_account_id)
);

CREATE INDEX IF NOT EXISTS idx_cf_accounts_org ON cloudflare_accounts(organization_id);
CREATE INDEX IF NOT EXISTS idx_cf_accounts_status ON cloudflare_accounts(organization_id, status);

CREATE TABLE IF NOT EXISTS oauth_states (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  state_hash TEXT NOT NULL UNIQUE,
  code_verifier_encrypted TEXT NOT NULL,
  code_verifier_iv TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  scopes TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_states_hash ON oauth_states(state_hash);

CREATE TABLE IF NOT EXISTS worker_projects (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  description TEXT DEFAULT '',
  main_module TEXT NOT NULL DEFAULT 'src/index.ts',
  compatibility_date TEXT NOT NULL DEFAULT '2026-01-01',
  compatibility_flags_json TEXT NOT NULL DEFAULT '[]',
  observability_enabled INTEGER NOT NULL DEFAULT 1,
  current_revision_id TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_worker_projects_org ON worker_projects(organization_id);

CREATE TABLE IF NOT EXISTS project_files (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  file_path TEXT NOT NULL,
  content_type TEXT NOT NULL DEFAULT 'application/javascript+module',
  size_bytes INTEGER NOT NULL DEFAULT 0,
  checksum_sha256 TEXT NOT NULL,
  content_text TEXT,
  r2_key TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(project_id, file_path)
);

CREATE INDEX IF NOT EXISTS idx_project_files_project ON project_files(project_id);

CREATE TABLE IF NOT EXISTS project_revisions (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  revision_number INTEGER NOT NULL,
  message TEXT DEFAULT '',
  main_module TEXT NOT NULL,
  compatibility_date TEXT NOT NULL,
  compatibility_flags_json TEXT NOT NULL DEFAULT '[]',
  manifest_json TEXT NOT NULL,
  r2_snapshot_key TEXT NOT NULL,
  checksum_sha256 TEXT NOT NULL,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  UNIQUE(project_id, revision_number)
);

CREATE INDEX IF NOT EXISTS idx_project_revisions_project ON project_revisions(project_id);

CREATE TABLE IF NOT EXISTS worker_configurations (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  environment_name TEXT NOT NULL DEFAULT 'production',
  cloudflare_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  compatibility_date TEXT,
  compatibility_flags_json TEXT,
  observability_enabled INTEGER,
  routes_json TEXT NOT NULL DEFAULT '[]',
  custom_domains_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_worker_configs_project ON worker_configurations(project_id);

CREATE TABLE IF NOT EXISTS worker_bindings (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  environment_name TEXT NOT NULL DEFAULT 'production',
  cloudflare_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  binding_type TEXT NOT NULL CHECK (binding_type IN ('plain_text', 'secret_text', 'kv_namespace', 'r2_bucket', 'd1', 'durable_object_namespace', 'service', 'queue')),
  binding_name TEXT NOT NULL,
  plain_value TEXT,
  encrypted_value TEXT,
  value_iv TEXT,
  key_version TEXT DEFAULT 'v1',
  resource_id TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  requires_remote_approval INTEGER NOT NULL DEFAULT 0,
  approved_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_worker_bindings_project ON worker_bindings(project_id);

CREATE TABLE IF NOT EXISTS account_worker_inventory (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  script_name TEXT NOT NULL,
  etag TEXT,
  compatibility_date TEXT,
  compatibility_flags_json TEXT NOT NULL DEFAULT '[]',
  usage_model TEXT,
  latest_version_id TEXT,
  latest_deployment_id TEXT,
  bindings_summary_json TEXT NOT NULL DEFAULT '[]',
  handlers_json TEXT NOT NULL DEFAULT '[]',
  modified_on_cf TEXT,
  is_deleted_remote INTEGER NOT NULL DEFAULT 0,
  external_change_detected INTEGER NOT NULL DEFAULT 0,
  managed_project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
  last_synced_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(cloudflare_account_id, script_name)
);

CREATE INDEX IF NOT EXISTS idx_inventory_org ON account_worker_inventory(organization_id);
CREATE INDEX IF NOT EXISTS idx_inventory_account ON account_worker_inventory(cloudflare_account_id);

CREATE TABLE IF NOT EXISTS deployment_batches (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  revision_id TEXT NOT NULL REFERENCES project_revisions(id) ON DELETE RESTRICT,
  environment_name TEXT NOT NULL DEFAULT 'production',
  mode TEXT NOT NULL CHECK (mode IN ('create-new', 'update-existing')),
  status TEXT NOT NULL CHECK (status IN ('Draft', 'Queued', 'Validating', 'Running', 'Success', 'Partial', 'Failed', 'Cancelled')),
  is_rollback INTEGER NOT NULL DEFAULT 0,
  rollback_from_batch_id TEXT,
  total_jobs INTEGER NOT NULL DEFAULT 0,
  succeeded_jobs INTEGER NOT NULL DEFAULT 0,
  failed_jobs INTEGER NOT NULL DEFAULT 0,
  cancelled_jobs INTEGER NOT NULL DEFAULT 0,
  initiated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  started_at TEXT,
  completed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deploy_batches_org ON deployment_batches(organization_id);
CREATE INDEX IF NOT EXISTS idx_deploy_batches_project ON deployment_batches(project_id);

CREATE TABLE IF NOT EXISTS deployments (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  batch_id TEXT NOT NULL REFERENCES deployment_batches(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  revision_id TEXT NOT NULL REFERENCES project_revisions(id) ON DELETE RESTRICT,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  target_script_name TEXT NOT NULL,
  environment_name TEXT NOT NULL DEFAULT 'production',
  mode TEXT NOT NULL CHECK (mode IN ('create-new', 'update-existing')),
  status TEXT NOT NULL CHECK (status IN ('Draft', 'Queued', 'Validating', 'Running', 'Success', 'Failed', 'Cancelled', 'Retrying')),
  idempotency_key TEXT NOT NULL UNIQUE,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  cf_version_id TEXT,
  cf_deployment_id TEXT,
  error_code TEXT,
  error_message TEXT,
  duration_ms INTEGER,
  logs_json TEXT NOT NULL DEFAULT '[]',
  initiated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  queued_at TEXT,
  started_at TEXT,
  completed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deployments_org ON deployments(organization_id);
CREATE INDEX IF NOT EXISTS idx_deployments_batch ON deployments(batch_id);
CREATE INDEX IF NOT EXISTS idx_deployments_account ON deployments(cloudflare_account_id);
CREATE INDEX IF NOT EXISTS idx_deployments_status ON deployments(organization_id, status);

CREATE TABLE IF NOT EXISTS deployment_attempts (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  attempt_number INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('Running', 'Success', 'Failed', 'Retrying')),
  http_status INTEGER,
  cf_ray_id TEXT,
  error_message TEXT,
  duration_ms INTEGER,
  started_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_deploy_attempts_deployment ON deployment_attempts(deployment_id);

CREATE TABLE IF NOT EXISTS deployment_versions (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  revision_id TEXT NOT NULL REFERENCES project_revisions(id) ON DELETE RESTRICT,
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  script_name TEXT NOT NULL,
  cf_version_id TEXT,
  cf_deployment_id TEXT,
  r2_snapshot_key TEXT NOT NULL,
  config_snapshot_json TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deploy_versions_project ON deployment_versions(project_id);
CREATE INDEX IF NOT EXISTS idx_deploy_versions_account ON deployment_versions(cloudflare_account_id);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('success', 'failure', 'denied')),
  ip_address TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org ON audit_logs(organization_id, created_at DESC);

CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  level TEXT NOT NULL CHECK (level IN ('info', 'warning', 'error', 'success')),
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  read_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notifications_org ON notifications(organization_id, created_at DESC);
