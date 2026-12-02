-- Phase 2D: Wrangler Configuration, Resource Provisioning Verification, and Build Lifecycle
-- Strictly additive migration preserving all existing schema and data.

ALTER TABLE worker_configurations ADD COLUMN config_format TEXT NOT NULL DEFAULT 'toml';
ALTER TABLE worker_configurations ADD COLUMN raw_config_text TEXT;
ALTER TABLE worker_configurations ADD COLUMN preserved_unknown_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE worker_configurations ADD COLUMN durable_objects_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE worker_configurations ADD COLUMN do_migrations_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE worker_configurations ADD COLUMN queues_consumers_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE worker_configurations ADD COLUMN build_config_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE worker_configurations ADD COLUMN assets_config_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE worker_configurations ADD COLUMN validation_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE worker_configurations ADD COLUMN last_saved_snapshot_json TEXT;
ALTER TABLE worker_configurations ADD COLUMN last_deployed_snapshot_json TEXT;
ALTER TABLE worker_configurations ADD COLUMN last_deployed_at TEXT;
ALTER TABLE worker_configurations ADD COLUMN sync_status TEXT NOT NULL DEFAULT 'saved_only';

ALTER TABLE deployment_provisioning_runs ADD COLUMN idempotency_key TEXT;
ALTER TABLE deployment_provisioning_runs ADD COLUMN verification_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE deployment_provisioning_runs ADD COLUMN selection_overrides_json TEXT NOT NULL DEFAULT '{}';

CREATE UNIQUE INDEX IF NOT EXISTS idx_deploy_prov_runs_idem
  ON deployment_provisioning_runs(organization_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS project_build_runners (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  runner_type TEXT NOT NULL CHECK (runner_type IN ('external_webhook', 'github_actions')),
  webhook_url TEXT,
  github_repo TEXT,
  github_workflow_id TEXT,
  github_ref TEXT,
  encrypted_auth_token TEXT,
  auth_token_iv TEXT,
  key_version TEXT NOT NULL DEFAULT 'v1',
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(organization_id, project_id)
);

CREATE INDEX IF NOT EXISTS idx_build_runners_org_proj
  ON project_build_runners(organization_id, project_id);

CREATE TABLE IF NOT EXISTS project_build_runs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  environment_name TEXT NOT NULL DEFAULT 'production',
  runner_type TEXT NOT NULL CHECK (runner_type IN ('external_webhook', 'github_actions', 'none')),
  status TEXT NOT NULL CHECK (
    status IN ('planned', 'approved', 'queued', 'running', 'succeeded', 'failed', 'cancelled', 'runner_unavailable')
  ) DEFAULT 'planned',
  package_manager TEXT,
  build_command TEXT,
  output_directory TEXT,
  detected_scripts_json TEXT NOT NULL DEFAULT '{}',
  plan_json TEXT NOT NULL DEFAULT '{}',
  logs_json TEXT NOT NULL DEFAULT '[]',
  external_run_id TEXT,
  external_run_url TEXT,
  error_message TEXT,
  idempotency_key TEXT,
  approved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  approved_at TEXT,
  started_at TEXT,
  completed_at TEXT,
  timeout_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_build_runs_org_proj
  ON project_build_runs(organization_id, project_id, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_build_runs_idem
  ON project_build_runs(organization_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
