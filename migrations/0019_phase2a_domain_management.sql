-- Phase 2A: Unified Domain Management, Safe Connection Mappings & Health Diagnostics

CREATE TABLE IF NOT EXISTS domain_profiles (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  cf_zone_id TEXT NOT NULL,
  domain_name TEXT NOT NULL,
  zone_status TEXT NOT NULL DEFAULT 'pending',
  zone_type TEXT DEFAULT 'full',
  paused INTEGER NOT NULL DEFAULT 0,
  nameservers_json TEXT NOT NULL DEFAULT '[]',
  original_nameservers_json TEXT NOT NULL DEFAULT '[]',
  ssl_status TEXT DEFAULT 'unavailable',
  ssl_mode TEXT,
  ssl_available INTEGER NOT NULL DEFAULT 0,
  last_checked_at TEXT,
  last_diagnostics_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, cf_zone_id)
);

CREATE INDEX IF NOT EXISTS idx_domain_profiles_org ON domain_profiles(organization_id, domain_name);
CREATE INDEX IF NOT EXISTS idx_domain_profiles_acct ON domain_profiles(cloudflare_account_id, cf_zone_id);

CREATE TABLE IF NOT EXISTS domain_mappings (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cloudflare_account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  cf_zone_id TEXT NOT NULL,
  zone_name TEXT NOT NULL,
  hostname TEXT NOT NULL,
  route_pattern TEXT NOT NULL DEFAULT '',
  destination_type TEXT NOT NULL CHECK (destination_type IN ('clareos_app', 'external_origin', 'dns_only')),
  project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
  target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL,
  target_script_name TEXT,
  proxy_mapping_id TEXT REFERENCES worker_proxy_mappings(id) ON DELETE SET NULL,
  cf_custom_domain_id TEXT,
  cf_route_id TEXT,
  dns_record_id TEXT,
  dns_record_type TEXT,
  dns_record_content TEXT,
  proxied INTEGER NOT NULL DEFAULT 0,
  expected_dns_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL CHECK (status IN ('active', 'pending', 'warning', 'error', 'disabled')) DEFAULT 'pending',
  last_verified_at TEXT,
  last_diagnostics_json TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, hostname, route_pattern)
);

CREATE INDEX IF NOT EXISTS idx_domain_mappings_org ON domain_mappings(organization_id, hostname);
CREATE INDEX IF NOT EXISTS idx_domain_mappings_zone ON domain_mappings(organization_id, cf_zone_id);
CREATE INDEX IF NOT EXISTS idx_domain_mappings_project ON domain_mappings(organization_id, project_id);
