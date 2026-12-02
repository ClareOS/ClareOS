-- Phase 2H: Preview Environments & Safe Lifecycle Management
-- Strictly additive migration preserving all existing production tables, deployments, bindings, and mappings.

CREATE TABLE IF NOT EXISTS preview_environments (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  environment_name TEXT NOT NULL,
  target_script_name TEXT NOT NULL,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  source_revision_id TEXT REFERENCES project_revisions(id) ON DELETE SET NULL,
  effective_revision_id TEXT REFERENCES project_revisions(id) ON DELETE SET NULL,
  deployed_revision_id TEXT REFERENCES project_revisions(id) ON DELETE SET NULL,
  git_ref TEXT,
  git_commit_sha TEXT,
  last_build_run_id TEXT REFERENCES project_build_runs(id) ON DELETE SET NULL,
  last_provisioning_run_id TEXT REFERENCES deployment_provisioning_runs(id) ON DELETE SET NULL,
  last_deployment_batch_id TEXT REFERENCES deployment_batches(id) ON DELETE SET NULL,
  last_deployment_id TEXT REFERENCES deployments(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (
    status IN (
      'pending',
      'provisioning',
      'building',
      'deploying',
      'ready',
      'failed',
      'expired',
      'deleting',
      'deleted',
      'unavailable'
    )
  ),
  lifecycle_step TEXT NOT NULL DEFAULT 'created',
  status_message TEXT,
  requires_confirmation INTEGER NOT NULL DEFAULT 1,
  confirmed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  confirmed_at TEXT,
  confirmation_digest TEXT,
  config_overrides_json TEXT NOT NULL DEFAULT '{}',
  shared_resource_approvals_json TEXT NOT NULL DEFAULT '{}',
  authorized_secret_reuse_json TEXT NOT NULL DEFAULT '[]',
  routing_mode TEXT NOT NULL DEFAULT 'workers_dev' CHECK (routing_mode IN ('workers_dev', 'custom_domain', 'worker_route')),
  preview_url TEXT,
  preview_url_source TEXT CHECK (
    preview_url_source IN ('workers_dev', 'custom_domain', 'worker_route', 'unavailable') OR preview_url_source IS NULL
  ),
  preview_hostname TEXT,
  preview_route_pattern TEXT,
  cf_zone_id TEXT,
  cf_route_id TEXT,
  cf_custom_domain_id TEXT,
  dns_record_id TEXT,
  routing_status TEXT NOT NULL DEFAULT 'not_configured' CHECK (
    routing_status IN ('not_configured', 'active', 'pending', 'failed', 'unavailable')
  ),
  routing_error TEXT,
  health_status TEXT NOT NULL DEFAULT 'not_run' CHECK (
    health_status IN ('not_run', 'succeeded', 'failed', 'unavailable')
  ),
  last_health_check_id TEXT,
  last_health_checked_at TEXT,
  cleanup_status TEXT NOT NULL DEFAULT 'not_needed' CHECK (
    cleanup_status IN ('not_needed', 'pending', 'in_progress', 'completed', 'cleanup_failed')
  ),
  cleanup_attempts INTEGER NOT NULL DEFAULT 0,
  last_cleanup_error TEXT,
  cleanup_lock_id TEXT,
  cleanup_lock_until TEXT,
  ttl_hours INTEGER NOT NULL DEFAULT 72 CHECK (ttl_hours >= 1 AND ttl_hours <= 720),
  last_activity_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  expired_at TEXT,
  deleted_at TEXT,
  idempotency_key TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CHECK (LOWER(environment_name) != 'production' AND LOWER(environment_name) != 'all')
);

CREATE INDEX IF NOT EXISTS idx_preview_envs_org_proj
  ON preview_environments(organization_id, project_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_preview_envs_status_exp
  ON preview_environments(status, expires_at);

CREATE INDEX IF NOT EXISTS idx_preview_envs_cleanup
  ON preview_environments(status, cleanup_status, cleanup_lock_until);

CREATE UNIQUE INDEX IF NOT EXISTS idx_preview_envs_active_slug
  ON preview_environments(organization_id, project_id, slug)
  WHERE deleted_at IS NULL AND status != 'deleted';

CREATE UNIQUE INDEX IF NOT EXISTS idx_preview_envs_active_script
  ON preview_environments(organization_id, cloudflare_account_id, target_script_name)
  WHERE deleted_at IS NULL AND status != 'deleted';

CREATE UNIQUE INDEX IF NOT EXISTS idx_preview_envs_active_hostname
  ON preview_environments(organization_id, preview_hostname)
  WHERE preview_hostname IS NOT NULL AND deleted_at IS NULL AND status != 'deleted';

CREATE UNIQUE INDEX IF NOT EXISTS idx_preview_envs_idem
  ON preview_environments(organization_id, project_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS preview_environment_resources (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  preview_environment_id TEXT NOT NULL REFERENCES preview_environments(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  binding_name TEXT NOT NULL,
  binding_type TEXT NOT NULL CHECK (
    binding_type IN (
      'd1',
      'kv_namespace',
      'r2_bucket',
      'queue',
      'durable_object_namespace',
      'service',
      'worker_script',
      'worker_route',
      'custom_domain',
      'dns_record'
    )
  ),
  resource_id TEXT NOT NULL,
  resource_name TEXT NOT NULL,
  cf_zone_id TEXT,
  ownership_mode TEXT NOT NULL CHECK (ownership_mode IN ('preview_owned', 'shared_approved')),
  provisioned_by_preview_id TEXT REFERENCES preview_environments(id) ON DELETE SET NULL,
  cleanup_status TEXT NOT NULL DEFAULT 'active' CHECK (
    cleanup_status IN ('active', 'cleaned', 'preserved_shared', 'cleanup_failed')
  ),
  cleanup_error TEXT,
  cleaned_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(preview_environment_id, binding_type, binding_name)
);

CREATE INDEX IF NOT EXISTS idx_preview_res_lookup
  ON preview_environment_resources(organization_id, cloudflare_account_id, binding_type, resource_id);

CREATE INDEX IF NOT EXISTS idx_preview_res_env
  ON preview_environment_resources(preview_environment_id, ownership_mode, cleanup_status);

CREATE TABLE IF NOT EXISTS preview_environment_events (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  preview_environment_id TEXT NOT NULL REFERENCES preview_environments(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('info', 'success', 'warning', 'error')) DEFAULT 'info',
  message TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_preview_events_env
  ON preview_environment_events(preview_environment_id, created_at DESC);

ALTER TABLE application_health_checks
  ADD COLUMN preview_environment_id TEXT REFERENCES preview_environments(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_app_health_checks_preview
  ON application_health_checks(preview_environment_id, checked_at DESC);
