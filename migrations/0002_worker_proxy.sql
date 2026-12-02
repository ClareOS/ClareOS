-- Worker Manager D1 Schema Migration 0002: Centralized Worker Proxy
PRAGMA foreign_keys = ON;

-- Store verified workers.dev subdomain per connected account (fetched from Cloudflare API)
ALTER TABLE cloudflare_accounts ADD COLUMN workers_dev_subdomain TEXT;

-- Store verified workers.dev URL and proxy status on Worker inventory and deployments
ALTER TABLE account_worker_inventory ADD COLUMN workers_dev_url TEXT;
ALTER TABLE account_worker_inventory ADD COLUMN workers_dev_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE account_worker_inventory ADD COLUMN proxy_status TEXT NOT NULL DEFAULT 'unconfigured';

ALTER TABLE deployments ADD COLUMN workers_dev_url TEXT;

-- Shared & dedicated Cloudflare Worker Routes managed in Primary Account zones
CREATE TABLE IF NOT EXISTS worker_proxy_routes (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  primary_cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  zone_id TEXT NOT NULL,
  zone_name TEXT NOT NULL,
  cf_route_id TEXT NOT NULL,
  pattern TEXT NOT NULL,
  script_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'error', 'removed')) DEFAULT 'active',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, zone_id, pattern)
);

CREATE INDEX IF NOT EXISTS idx_proxy_routes_org ON worker_proxy_routes(organization_id);
CREATE INDEX IF NOT EXISTS idx_proxy_routes_zone ON worker_proxy_routes(zone_id);

-- Hostname-to-Worker Routing Registry
CREATE TABLE IF NOT EXISTS worker_proxy_mappings (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  primary_cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  primary_zone_id TEXT NOT NULL,
  primary_zone_name TEXT NOT NULL,
  proxy_worker_script_name TEXT NOT NULL,
  public_hostname TEXT NOT NULL,
  route_pattern TEXT NOT NULL,
  route_id TEXT,
  route_status TEXT NOT NULL CHECK (route_status IN ('active', 'pending', 'error', 'removed')) DEFAULT 'pending',
  secondary_cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  worker_project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
  secondary_worker_script_name TEXT NOT NULL,
  upstream_worker_url TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'pending', 'error')) DEFAULT 'pending',
  health_status TEXT NOT NULL CHECK (health_status IN ('healthy', 'unhealthy', 'unknown')) DEFAULT 'unknown',
  health_check_path TEXT NOT NULL DEFAULT '/',
  last_health_check_at TEXT,
  last_health_latency_ms INTEGER,
  last_health_error TEXT,
  header_policy_json TEXT NOT NULL DEFAULT '{"forwardAuthorization":false,"forwardCookies":false,"addForwardedHost":true}',
  deployment_step_error TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, public_hostname)
);

CREATE INDEX IF NOT EXISTS idx_proxy_mappings_org ON worker_proxy_mappings(organization_id);
CREATE INDEX IF NOT EXISTS idx_proxy_mappings_status ON worker_proxy_mappings(organization_id, status);
CREATE INDEX IF NOT EXISTS idx_proxy_mappings_hostname ON worker_proxy_mappings(public_hostname);
CREATE INDEX IF NOT EXISTS idx_proxy_mappings_secondary ON worker_proxy_mappings(secondary_cloudflare_account_id);

-- Proxy Request Logs (metadata only; never stores auth headers, cookies, bodies, or secrets)
CREATE TABLE IF NOT EXISTS worker_proxy_logs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  mapping_id TEXT REFERENCES worker_proxy_mappings(id) ON DELETE SET NULL,
  correlation_id TEXT NOT NULL,
  public_hostname TEXT NOT NULL,
  http_method TEXT NOT NULL,
  request_path TEXT NOT NULL,
  upstream_hostname TEXT,
  response_status INTEGER NOT NULL,
  latency_ms INTEGER NOT NULL,
  error_category TEXT,
  error_message TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proxy_logs_org_time ON worker_proxy_logs(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_proxy_logs_hostname ON worker_proxy_logs(public_hostname, created_at DESC);
