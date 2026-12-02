-- Phase 5 (F-08, F-09, F-10, F-11, F-19, F-20, F-21, F-23, F-24):
-- Security hardening, atomic webhook deduplication, TOTP replay counters, AI governance,
-- immutable rollback manifests, inventory sync integrity, retention indexes & migration locks.

ALTER TABLE git_webhook_deliveries ADD COLUMN outcome_json TEXT;
ALTER TABLE git_webhook_deliveries ADD COLUMN http_status INTEGER;

CREATE UNIQUE INDEX IF NOT EXISTS idx_git_deliveries_trigger_delivery
  ON git_webhook_deliveries(trigger_id, delivery_id)
  WHERE delivery_id IS NOT NULL;

ALTER TABLE users ADD COLUMN totp_last_counter INTEGER;

ALTER TABLE organizations ADD COLUMN ai_enabled INTEGER NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS ai_usage_daily (
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  day_utc TEXT NOT NULL,
  request_count INTEGER NOT NULL DEFAULT 0,
  char_count INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (organization_id, day_utc)
);

ALTER TABLE deployments ADD COLUMN cf_etag TEXT;
ALTER TABLE deployment_versions ADD COLUMN cf_etag TEXT;
ALTER TABLE deployment_versions ADD COLUMN effective_manifest_json TEXT;

ALTER TABLE cloudflare_accounts ADD COLUMN last_attempted_sync_at TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN last_successful_sync_at TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN sync_partial_error TEXT;

CREATE INDEX IF NOT EXISTS idx_proxy_logs_created ON worker_proxy_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_git_deliveries_created ON git_webhook_deliveries(created_at);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_created ON alert_deliveries(created_at);
CREATE INDEX IF NOT EXISTS idx_tail_sessions_expires ON worker_tail_sessions(expires_at, status);
CREATE INDEX IF NOT EXISTS idx_deploy_attempts_started ON deployment_attempts(started_at);

CREATE TABLE IF NOT EXISTS _wm_migration_locks (
  id TEXT PRIMARY KEY,
  holder_id TEXT NOT NULL,
  acquired_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
