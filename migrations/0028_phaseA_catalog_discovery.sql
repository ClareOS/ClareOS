-- Phase A: Deployable Repository Catalog Discovery & Metadata Storage
CREATE TABLE IF NOT EXISTS catalog_discovery_cursors (
  id TEXT PRIMARY KEY,
  source_key TEXT NOT NULL UNIQUE,
  source_type TEXT NOT NULL CHECK (source_type IN ('cloudflare_org', 'github_search', 'explicit_repo')),
  owner TEXT,
  query TEXT,
  cursor_token TEXT,
  last_page INTEGER NOT NULL DEFAULT 0,
  etag TEXT,
  status TEXT NOT NULL DEFAULT 'idle' CHECK (status IN ('idle', 'syncing', 'rate_limited', 'error')),
  last_error TEXT,
  rate_limit_remaining INTEGER,
  rate_limit_reset_at TEXT,
  items_discovered INTEGER NOT NULL DEFAULT 0,
  last_synced_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_catalog_cursors_status ON catalog_discovery_cursors(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS catalog_discovery_runs (
  id TEXT PRIMARY KEY,
  source_key TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'partial', 'rate_limited', 'failed')),
  discovered_count INTEGER NOT NULL DEFAULT 0,
  updated_count INTEGER NOT NULL DEFAULT 0,
  monorepo_subdirs_count INTEGER NOT NULL DEFAULT 0,
  rate_limit_remaining INTEGER,
  rate_limit_reset_at TEXT,
  error_message TEXT,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_catalog_discovery_runs_source ON catalog_discovery_runs(source_key, started_at DESC);

CREATE TABLE IF NOT EXISTS catalog_repositories (
  id TEXT PRIMARY KEY,
  source_key TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT 'github',
  repo_full_name TEXT NOT NULL,
  repo_owner TEXT NOT NULL,
  repo_name TEXT NOT NULL,
  subdir_path TEXT NOT NULL DEFAULT '',
  is_monorepo_entry INTEGER NOT NULL DEFAULT 0,
  is_official_cloudflare INTEGER NOT NULL DEFAULT 0,
  html_url TEXT NOT NULL,
  default_branch TEXT NOT NULL DEFAULT 'main',
  latest_commit_sha TEXT,
  description TEXT NOT NULL DEFAULT '',
  topics_json TEXT NOT NULL DEFAULT '[]',
  primary_language TEXT,
  stars_count INTEGER NOT NULL DEFAULT 0,
  forks_count INTEGER NOT NULL DEFAULT 0,
  archived INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  license_spdx TEXT,
  license_name TEXT,
  repo_pushed_at TEXT,
  repo_updated_at TEXT,
  discovered_at TEXT NOT NULL,
  last_synced_at TEXT NOT NULL,
  latest_evaluation_id TEXT,
  last_evaluated_commit_sha TEXT,
  last_evaluated_at TEXT,
  evaluation_status TEXT NOT NULL DEFAULT 'not_evaluated' CHECK (evaluation_status IN ('not_evaluated', 'pending', 'running', 'completed', 'incomplete', 'failed')),
  suggested_classification TEXT,
  evaluation_retry_count INTEGER NOT NULL DEFAULT 0,
  next_evaluation_retry_at TEXT,
  last_evaluation_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(provider, repo_full_name, subdir_path)
);

CREATE INDEX IF NOT EXISTS idx_catalog_repos_official_stars ON catalog_repositories(is_official_cloudflare DESC, stars_count DESC);
CREATE INDEX IF NOT EXISTS idx_catalog_repos_eval_status ON catalog_repositories(evaluation_status, suggested_classification);
CREATE INDEX IF NOT EXISTS idx_catalog_repos_full_name ON catalog_repositories(repo_full_name);
CREATE INDEX IF NOT EXISTS idx_catalog_repos_synced ON catalog_repositories(last_synced_at DESC);
