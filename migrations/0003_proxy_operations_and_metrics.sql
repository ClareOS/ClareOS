-- Worker Manager D1 Schema Migration 0003: Proxy Operation State Machine & Health History
PRAGMA foreign_keys = ON;

ALTER TABLE worker_proxy_mappings ADD COLUMN operation_status TEXT NOT NULL DEFAULT 'Active';

-- Tracks each proxy deployment / update / retry / cleanup workflow step-by-step
CREATE TABLE IF NOT EXISTS worker_proxy_operations (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  mapping_id TEXT NOT NULL REFERENCES worker_proxy_mappings(id) ON DELETE CASCADE,
  action TEXT NOT NULL CHECK (action IN ('create', 'update', 'retry', 'enable', 'disable', 'cleanup')),
  operation_status TEXT NOT NULL,
  steps_json TEXT NOT NULL DEFAULT '[]',
  created_resources_json TEXT NOT NULL DEFAULT '{}',
  error_message TEXT,
  initiated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proxy_ops_mapping ON worker_proxy_operations(mapping_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_proxy_ops_org ON worker_proxy_operations(organization_id, created_at DESC);

-- Historical upstream health checks for latency & availability tracking
CREATE TABLE IF NOT EXISTS worker_proxy_health_checks (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  mapping_id TEXT NOT NULL REFERENCES worker_proxy_mappings(id) ON DELETE CASCADE,
  health_status TEXT NOT NULL CHECK (health_status IN ('healthy', 'unhealthy', 'unknown', 'disabled')),
  http_status INTEGER,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  error_message TEXT,
  checked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proxy_health_mapping ON worker_proxy_health_checks(mapping_id, checked_at DESC);
