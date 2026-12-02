-- Phase B Security & Correctness Hardening:
-- 1. Enforce database-level immutability on finalized catalog_evaluation_runs rows.
-- 2. Enforce cross-repository pointer integrity on catalog_repositories.latest_evaluation_id.
-- 3. Add explicit lock expiration timestamp and per-repository running evaluation lock.

ALTER TABLE catalog_evaluation_runs ADD COLUMN lock_expires_at TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_eval_repo_running_lock
  ON catalog_evaluation_runs(catalog_repository_id)
  WHERE evaluation_status = 'running';

CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_immutable_update
BEFORE UPDATE ON catalog_evaluation_runs
WHEN OLD.evaluation_status != 'running'
BEGIN
  SELECT RAISE(ABORT, 'Catalog evaluation runs are immutable once finalized');
END;

CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_immutable_identity
BEFORE UPDATE ON catalog_evaluation_runs
WHEN NEW.id != OLD.id
  OR NEW.catalog_repository_id != OLD.catalog_repository_id
  OR NEW.repository_commit_sha != OLD.repository_commit_sha
  OR NEW.created_at != OLD.created_at
BEGIN
  SELECT RAISE(ABORT, 'Catalog evaluation run identity fields cannot be modified');
END;

CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_valid_transition
BEFORE UPDATE ON catalog_evaluation_runs
WHEN OLD.evaluation_status = 'running'
  AND NEW.evaluation_status NOT IN ('completed', 'incomplete', 'failed')
BEGIN
  SELECT RAISE(ABORT, 'Running catalog evaluation can only transition to completed, incomplete, or failed');
END;

CREATE TRIGGER IF NOT EXISTS trg_catalog_repo_valid_latest_eval_insert
BEFORE INSERT ON catalog_repositories
WHEN NEW.latest_evaluation_id IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM catalog_evaluation_runs e
    WHERE e.id = NEW.latest_evaluation_id AND e.catalog_repository_id = NEW.id
  )
BEGIN
  SELECT RAISE(ABORT, 'latest_evaluation_id must reference an evaluation run belonging to this repository');
END;

CREATE TRIGGER IF NOT EXISTS trg_catalog_repo_valid_latest_eval_update
BEFORE UPDATE OF latest_evaluation_id ON catalog_repositories
WHEN NEW.latest_evaluation_id IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM catalog_evaluation_runs e
    WHERE e.id = NEW.latest_evaluation_id AND e.catalog_repository_id = NEW.id
  )
BEGIN
  SELECT RAISE(ABORT, 'latest_evaluation_id must reference an evaluation run belonging to this repository');
END;
