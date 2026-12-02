-- Phase E: Guided Application Installation & Deployment Experience
-- Adds persistent resumable guided installation sessions, encrypted secret staging,
-- immutable provenance snapshots, and installation lifecycle event tracking.

CREATE TABLE IF NOT EXISTS application_installations (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  template_id TEXT REFERENCES application_templates(id) ON DELETE SET NULL,
  template_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL,
  template_source_type TEXT NOT NULL CHECK (template_source_type IN ('builtin', 'organization', 'platform_catalog')),
  template_name TEXT NOT NULL,
  template_slug TEXT NOT NULL,
  template_version_number INTEGER NOT NULL,
  template_checksum_sha256 TEXT NOT NULL,
  provenance_snapshot_json TEXT NOT NULL DEFAULT '{}',
  project_mode TEXT NOT NULL DEFAULT 'create_new' CHECK (project_mode IN ('create_new', 'existing')),
  project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
  cloudflare_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
  environment_name TEXT NOT NULL DEFAULT 'production',
  target_script_name TEXT,
  lifecycle_status TEXT NOT NULL CHECK (
    lifecycle_status IN (
      'draft',
      'configuring',
      'validation_pending',
      'ready_for_review',
      'awaiting_confirmation',
      'provisioning',
      'building',
      'deploying',
      'verifying',
      'installed',
      'partially_installed',
      'failed',
      'cancelled'
    )
  ),
  current_step INTEGER NOT NULL DEFAULT 1,
  app_name TEXT NOT NULL DEFAULT '',
  app_description TEXT NOT NULL DEFAULT '',
  config_json TEXT NOT NULL DEFAULT '{}',
  resource_plan_json TEXT NOT NULL DEFAULT '{}',
  build_plan_json TEXT NOT NULL DEFAULT '{}',
  secret_names_status_json TEXT NOT NULL DEFAULT '[]',
  step_results_json TEXT NOT NULL DEFAULT '{}',
  confirmation_digest TEXT,
  confirmed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  confirmed_at TEXT,
  idempotency_key TEXT,
  active_operation_lock TEXT,
  active_lock_expires_at TEXT,
  provisioning_run_id TEXT,
  build_run_id TEXT,
  deployment_batch_id TEXT,
  deployment_id TEXT,
  revision_id TEXT,
  health_check_id TEXT,
  deployment_url TEXT,
  last_error_code TEXT,
  last_error_message TEXT,
  last_error_guidance_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  completed_at TEXT,
  cancelled_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_app_installs_org_status
  ON application_installations(organization_id, lifecycle_status, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_app_installs_project
  ON application_installations(organization_id, project_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_app_installs_template
  ON application_installations(organization_id, template_id, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_installs_org_idem
  ON application_installations(organization_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

-- Encrypted secret staging table for guided installations.
-- Values are encrypted server-side with AES-256-GCM before storage and are never returned in GET responses.
CREATE TABLE IF NOT EXISTS application_installation_secrets (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  installation_id TEXT NOT NULL REFERENCES application_installations(id) ON DELETE CASCADE,
  secret_name TEXT NOT NULL,
  encrypted_value TEXT NOT NULL,
  value_iv TEXT NOT NULL,
  key_version TEXT NOT NULL DEFAULT 'v1',
  configured_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(installation_id, secret_name)
);

CREATE INDEX IF NOT EXISTS idx_app_install_secrets_install
  ON application_installation_secrets(installation_id);

-- Non-secret lifecycle audit trail per guided installation.
CREATE TABLE IF NOT EXISTS application_installation_events (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  installation_id TEXT NOT NULL REFERENCES application_installations(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  from_status TEXT,
  to_status TEXT,
  step_number INTEGER,
  status TEXT NOT NULL CHECK (status IN ('info', 'success', 'warning', 'error')),
  summary TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_app_install_events_install
  ON application_installation_events(installation_id, created_at DESC);
