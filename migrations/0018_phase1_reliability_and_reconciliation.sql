-- Migration 0018: Phase 1 Foundation Reconciliation & Reliability Columns
-- Additive, idempotent columns & indexes for:
-- 1) Reconciling cloudflare_access_configs (0013 vs security-center route expectations)
-- 2) Git webhook exact-commit source sync state & token storage
-- 3) Scheduled Canary evaluation lease locks & metric attribution state
-- 4) Scheduled Proxy 3-layer health diagnostics, lock state & alert deduplication

-- 1. Reconcile cloudflare_access_configs schema cleanly without dropping existing rows
ALTER TABLE cloudflare_access_configs ADD COLUMN id TEXT;
ALTER TABLE cloudflare_access_configs ADD COLUMN enforce_admin_routes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cloudflare_access_configs ADD COLUMN auto_provision_users INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cloudflare_access_configs ADD COLUMN created_by TEXT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE cloudflare_access_configs ADD COLUMN created_at TEXT;

UPDATE cloudflare_access_configs
SET id = COALESCE(id, organization_id),
    created_at = COALESCE(created_at, updated_at)
WHERE id IS NULL OR created_at IS NULL;

-- 2. Git webhook source synchronization support
ALTER TABLE project_git_triggers ADD COLUMN encrypted_github_token TEXT;
ALTER TABLE project_git_triggers ADD COLUMN github_token_iv TEXT;
ALTER TABLE project_git_triggers ADD COLUMN last_sync_status TEXT;
ALTER TABLE project_git_triggers ADD COLUMN last_sync_error TEXT;
ALTER TABLE project_git_triggers ADD COLUMN last_synced_at TEXT;

ALTER TABLE project_files ADD COLUMN managed_source TEXT NOT NULL DEFAULT 'manual';

ALTER TABLE git_webhook_deliveries ADD COLUMN synced_files_count INTEGER;
ALTER TABLE git_webhook_deliveries ADD COLUMN revision_id TEXT;

-- 3. Scheduled Canary automation state & locking
ALTER TABLE worker_canary_rollouts ADD COLUMN evaluation_lock_id TEXT;
ALTER TABLE worker_canary_rollouts ADD COLUMN evaluation_lock_until TEXT;
ALTER TABLE worker_canary_rollouts ADD COLUMN last_metric_source TEXT;
ALTER TABLE worker_canary_rollouts ADD COLUMN last_error_rate_percent REAL;
ALTER TABLE worker_canary_rollouts ADD COLUMN last_sample_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE worker_canary_rollouts ADD COLUMN health_state TEXT NOT NULL DEFAULT 'healthy';
ALTER TABLE worker_canary_rollouts ADD COLUMN degradation_alert_sent_at TEXT;

CREATE INDEX IF NOT EXISTS idx_canary_rollouts_status_eval
  ON worker_canary_rollouts(status, last_evaluated_at, evaluation_lock_until);

-- 4. Proxy 3-layer diagnostics, scheduled lock & alert deduplication
ALTER TABLE worker_proxy_mappings ADD COLUMN last_health_failure_category TEXT;
ALTER TABLE worker_proxy_mappings ADD COLUMN last_health_diagnostics_json TEXT;
ALTER TABLE worker_proxy_mappings ADD COLUMN health_check_lock_id TEXT;
ALTER TABLE worker_proxy_mappings ADD COLUMN health_check_lock_until TEXT;
ALTER TABLE worker_proxy_mappings ADD COLUMN unhealthy_alert_sent_at TEXT;
ALTER TABLE worker_proxy_mappings ADD COLUMN last_health_transition_at TEXT;

ALTER TABLE worker_proxy_health_checks ADD COLUMN failure_category TEXT;
ALTER TABLE worker_proxy_health_checks ADD COLUMN diagnostics_json TEXT;

CREATE INDEX IF NOT EXISTS idx_proxy_mappings_status_health
  ON worker_proxy_mappings(status, last_health_check_at, health_check_lock_until);
