-- Phase 4 (F-06, F-07): Worker lease locking, unique attempt numbers, queue durability & DLQ tracking

ALTER TABLE deployments ADD COLUMN lease_owner TEXT;
ALTER TABLE deployments ADD COLUMN lease_expires_at TEXT;
ALTER TABLE deployments ADD COLUMN queue_status TEXT NOT NULL DEFAULT 'queued';
ALTER TABLE deployments ADD COLUMN last_error_at TEXT;
ALTER TABLE deployments ADD COLUMN next_retry_at TEXT;

CREATE INDEX IF NOT EXISTS idx_deployments_lease ON deployments(status, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_deployments_queue_status ON deployments(organization_id, queue_status);

CREATE UNIQUE INDEX IF NOT EXISTS idx_deploy_attempts_unique
  ON deployment_attempts(deployment_id, attempt_number);

CREATE TABLE IF NOT EXISTS deployment_dlq (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  batch_id TEXT NOT NULL REFERENCES deployment_batches(id) ON DELETE CASCADE,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  error_code TEXT,
  error_message TEXT,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('dead_lettered', 'replayed')) DEFAULT 'dead_lettered',
  replayed_at TEXT,
  replayed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  UNIQUE(deployment_id)
);

CREATE INDEX IF NOT EXISTS idx_deploy_dlq_org_status
  ON deployment_dlq(organization_id, status, created_at DESC);
