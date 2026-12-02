-- Phase 3 (F-04, F-05): Exact deployment idempotency & transactional outbox reliability

CREATE TABLE IF NOT EXISTS deployment_idempotency (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  idempotency_key TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL,
  batch_id TEXT NOT NULL REFERENCES deployment_batches(id) ON DELETE CASCADE,
  response_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(organization_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_deploy_idempotency_org_key
  ON deployment_idempotency(organization_id, idempotency_key);

CREATE TABLE IF NOT EXISTS deployment_outbox (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  batch_id TEXT NOT NULL REFERENCES deployment_batches(id) ON DELETE CASCADE,
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'dispatched', 'failed')) DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  created_at TEXT NOT NULL,
  dispatched_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_deploy_outbox_status
  ON deployment_outbox(status, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_deploy_outbox_batch
  ON deployment_outbox(batch_id);
