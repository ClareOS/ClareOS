-- Phase B: Immutable Catalog Evaluation Runs & Compatibility Evidence
CREATE TABLE IF NOT EXISTS catalog_evaluation_runs (
  id TEXT PRIMARY KEY,
  catalog_repository_id TEXT NOT NULL REFERENCES catalog_repositories(id) ON DELETE CASCADE,
  repository_commit_sha TEXT NOT NULL,
  evaluator_version TEXT NOT NULL,
  evaluation_status TEXT NOT NULL CHECK (evaluation_status IN ('pending', 'running', 'completed', 'incomplete', 'failed')),
  suggested_classification TEXT NOT NULL,
  deployment_target TEXT NOT NULL,
  complexity TEXT NOT NULL CHECK (complexity IN ('low', 'medium', 'high', 'unknown')),
  checks_json TEXT NOT NULL DEFAULT '{}',
  supported_services_json TEXT NOT NULL DEFAULT '[]',
  required_bindings_json TEXT NOT NULL DEFAULT '[]',
  environment_variables_json TEXT NOT NULL DEFAULT '[]',
  secret_declarations_json TEXT NOT NULL DEFAULT '[]',
  external_services_json TEXT NOT NULL DEFAULT '[]',
  build_manifest_json TEXT NOT NULL DEFAULT '{}',
  dependency_risks_json TEXT NOT NULL DEFAULT '[]',
  security_findings_json TEXT NOT NULL DEFAULT '[]',
  license_findings_json TEXT NOT NULL DEFAULT '{}',
  blocking_reasons_json TEXT NOT NULL DEFAULT '[]',
  warning_reasons_json TEXT NOT NULL DEFAULT '[]',
  evaluated_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_catalog_eval_repo_time
  ON catalog_evaluation_runs(catalog_repository_id, evaluated_at DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_catalog_eval_repo_sha
  ON catalog_evaluation_runs(catalog_repository_id, repository_commit_sha);

CREATE INDEX IF NOT EXISTS idx_catalog_eval_classification
  ON catalog_evaluation_runs(suggested_classification, evaluation_status);

-- Concurrency protection: at most one active running evaluation per repository commit
CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_eval_running_lock
  ON catalog_evaluation_runs(catalog_repository_id, repository_commit_sha)
  WHERE evaluation_status = 'running';

CREATE INDEX IF NOT EXISTS idx_catalog_repos_latest_eval
  ON catalog_repositories(latest_evaluation_id);

CREATE INDEX IF NOT EXISTS idx_catalog_repos_eval_queue
  ON catalog_repositories(evaluation_status, next_evaluation_retry_at);
