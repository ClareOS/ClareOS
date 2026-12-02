-- Phase 2E: Unified Sites & Apps Experience, Guided Application Onboarding, and Website Health Diagnostics
-- Strictly additive migration preserving all existing schema and data.

CREATE TABLE IF NOT EXISTS application_onboarding_states (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT REFERENCES worker_projects(id) ON DELETE CASCADE,
  app_name TEXT,
  status TEXT NOT NULL CHECK (status IN ('in_progress', 'completed', 'paused')) DEFAULT 'in_progress',
  current_step INTEGER NOT NULL DEFAULT 1,
  skipped_steps_json TEXT NOT NULL DEFAULT '[]',
  step_data_json TEXT NOT NULL DEFAULT '{}',
  last_error TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_app_onboarding_org
  ON application_onboarding_states(organization_id, updated_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_onboarding_proj
  ON application_onboarding_states(organization_id, project_id)
  WHERE project_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS application_health_checks (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  target_url TEXT NOT NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('custom_domain', 'workers_dev', 'proxy', 'route', 'manual')),
  check_status TEXT NOT NULL CHECK (check_status IN ('succeeded', 'failed', 'unavailable')),
  http_status INTEGER,
  response_time_ms INTEGER,
  ssl_status TEXT,
  dns_status TEXT,
  route_status TEXT,
  error_message TEXT,
  diagnostics_json TEXT NOT NULL DEFAULT '{}',
  checked_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  checked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_app_health_checks_org_proj
  ON application_health_checks(organization_id, project_id, checked_at DESC);
