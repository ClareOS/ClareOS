-- Phase 2F: Scheduled Website Health Monitoring, Alerting & Incident Lifecycle, Live Tail Telemetry, and Error Doctor Diagnostics
-- Strictly additive migration preserving all existing schema and data.

CREATE TABLE IF NOT EXISTS application_monitoring_configs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 0,
  interval_seconds INTEGER NOT NULL DEFAULT 300 CHECK (interval_seconds >= 60 AND interval_seconds <= 86400),
  target_url TEXT,
  source_type TEXT NOT NULL DEFAULT 'custom_domain' CHECK (source_type IN ('custom_domain', 'workers_dev', 'proxy', 'route', 'manual')),
  expected_status_min INTEGER NOT NULL DEFAULT 200 CHECK (expected_status_min >= 100 AND expected_status_min <= 599),
  expected_status_max INTEGER NOT NULL DEFAULT 399 CHECK (expected_status_max >= 100 AND expected_status_max <= 599),
  expected_body_substring TEXT,
  latency_degraded_ms INTEGER NOT NULL DEFAULT 2500 CHECK (latency_degraded_ms >= 100 AND latency_degraded_ms <= 30000),
  failure_threshold INTEGER NOT NULL DEFAULT 2 CHECK (failure_threshold >= 1 AND failure_threshold <= 10),
  recovery_threshold INTEGER NOT NULL DEFAULT 1 CHECK (recovery_threshold >= 1 AND recovery_threshold <= 5),
  notify_on_failure INTEGER NOT NULL DEFAULT 1,
  notify_on_recovery INTEGER NOT NULL DEFAULT 1,
  notify_email TEXT,
  current_state TEXT NOT NULL DEFAULT 'not_yet_checked' CHECK (current_state IN ('not_configured', 'not_yet_checked', 'healthy', 'degraded', 'failed', 'unavailable')),
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  consecutive_successes INTEGER NOT NULL DEFAULT 0,
  last_check_at TEXT,
  last_success_at TEXT,
  last_failure_at TEXT,
  last_recovered_at TEXT,
  last_http_status INTEGER,
  last_latency_ms INTEGER,
  last_tls_status TEXT,
  last_tls_expires_at TEXT,
  last_dns_status TEXT,
  last_error TEXT,
  lock_id TEXT,
  lock_until TEXT,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, project_id)
);

CREATE INDEX IF NOT EXISTS idx_app_monitoring_org_enabled
  ON application_monitoring_configs(organization_id, enabled, last_check_at);

CREATE INDEX IF NOT EXISTS idx_app_monitoring_due
  ON application_monitoring_configs(enabled, lock_until, last_check_at);

ALTER TABLE application_health_checks ADD COLUMN is_scheduled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE application_health_checks ADD COLUMN degraded_reason TEXT;
ALTER TABLE application_health_checks ADD COLUMN tls_expires_at TEXT;
ALTER TABLE application_health_checks ADD COLUMN tls_issuer TEXT;
ALTER TABLE application_health_checks ADD COLUMN response_bytes_read INTEGER;

CREATE TABLE IF NOT EXISTS monitoring_incidents (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT REFERENCES worker_projects(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'warning', 'info')) DEFAULT 'warning',
  status TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'investigating', 'resolved')) DEFAULT 'open',
  trigger_source TEXT NOT NULL CHECK (trigger_source IN ('health_monitor', 'deployment', 'proxy', 'canary', 'manual')) DEFAULT 'health_monitor',
  target_url TEXT,
  related_deployment_id TEXT,
  related_account_id TEXT,
  failure_count INTEGER NOT NULL DEFAULT 1,
  consecutive_failures INTEGER NOT NULL DEFAULT 1,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  acknowledged_at TEXT,
  acknowledged_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  resolved_at TEXT,
  resolved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  resolution_note TEXT,
  notification_status_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_monitoring_incidents_org_status
  ON monitoring_incidents(organization_id, status, last_seen_at DESC);

CREATE INDEX IF NOT EXISTS idx_monitoring_incidents_fp
  ON monitoring_incidents(organization_id, fingerprint, status);

CREATE INDEX IF NOT EXISTS idx_monitoring_incidents_proj
  ON monitoring_incidents(organization_id, project_id, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS monitoring_incident_events (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  incident_id TEXT NOT NULL REFERENCES monitoring_incidents(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL CHECK (event_type IN ('opened', 'failure_recorded', 'degraded_recorded', 'recovered', 'status_changed', 'notification_sent', 'notification_failed', 'note_added', 'ai_explanation_generated')),
  message TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_events_inc
  ON monitoring_incident_events(incident_id, created_at DESC);

ALTER TABLE worker_tail_sessions ADD COLUMN project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL;
ALTER TABLE worker_tail_sessions ADD COLUMN stream_mode TEXT NOT NULL DEFAULT 'sse_proxy';
ALTER TABLE worker_tail_sessions ADD COLUMN max_duration_seconds INTEGER NOT NULL DEFAULT 900;
ALTER TABLE worker_tail_sessions ADD COLUMN filters_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE worker_tail_sessions ADD COLUMN last_activity_at TEXT;
ALTER TABLE worker_tail_sessions ADD COLUMN closed_at TEXT;
ALTER TABLE worker_tail_sessions ADD COLUMN events_streamed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE worker_tail_sessions ADD COLUMN last_error TEXT;
