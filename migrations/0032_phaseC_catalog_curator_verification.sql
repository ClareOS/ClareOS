-- Phase C: Curator Verification & Trust Governance
-- Adds platform-level catalog curator authorization (independent of tenant RBAC),
-- immutable append-only curator verification records bound to exact repository + commit + evaluation run,
-- active review session tracking for 'in_review' lifecycle visibility, and DB-level integrity triggers.

CREATE TABLE IF NOT EXISTS platform_catalog_curators (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
  provisioned_by TEXT NOT NULL,
  provision_source TEXT NOT NULL CHECK (provision_source IN ('cli_bootstrap', 'env_allowlist')),
  notes TEXT NOT NULL DEFAULT '',
  granted_at TEXT NOT NULL,
  revoked_at TEXT,
  revoked_by TEXT,
  revoke_reason TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_platform_curators_status
  ON platform_catalog_curators(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS catalog_curator_verifications (
  id TEXT PRIMARY KEY,
  catalog_repository_id TEXT NOT NULL REFERENCES catalog_repositories(id) ON DELETE CASCADE,
  repository_commit_sha TEXT NOT NULL,
  evaluation_run_id TEXT NOT NULL REFERENCES catalog_evaluation_runs(id) ON DELETE CASCADE,
  curator_user_id TEXT NOT NULL,
  curator_identity_snapshot TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected', 'changes_requested', 'revoked')),
  policy_version TEXT NOT NULL,
  checklist_json TEXT NOT NULL,
  public_summary TEXT NOT NULL DEFAULT '',
  private_notes TEXT NOT NULL DEFAULT '',
  supersedes_verification_id TEXT REFERENCES catalog_curator_verifications(id),
  revocation_reason TEXT,
  verified_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_catalog_verif_repo_time
  ON catalog_curator_verifications(catalog_repository_id, verified_at DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_catalog_verif_eval
  ON catalog_curator_verifications(evaluation_run_id);

CREATE INDEX IF NOT EXISTS idx_catalog_verif_supersedes
  ON catalog_curator_verifications(supersedes_verification_id);

CREATE TABLE IF NOT EXISTS catalog_curator_review_claims (
  catalog_repository_id TEXT PRIMARY KEY REFERENCES catalog_repositories(id) ON DELETE CASCADE,
  repository_commit_sha TEXT NOT NULL,
  evaluation_run_id TEXT NOT NULL REFERENCES catalog_evaluation_runs(id) ON DELETE CASCADE,
  curator_user_id TEXT NOT NULL,
  started_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Database-level verification integrity enforcement:
-- 1. Referenced evaluation_run_id must belong to the same catalog_repository_id and exact repository_commit_sha.
-- 2. An 'approved' decision can only reference a 'completed' static evaluation run.
-- 3. A 'revoked' decision must supersede an existing 'approved' verification for the same repository
--    and cannot revoke an already-revoked verification.
CREATE TRIGGER IF NOT EXISTS trg_catalog_verif_validate_insert
BEFORE INSERT ON catalog_curator_verifications
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM catalog_evaluation_runs e
      WHERE e.id = NEW.evaluation_run_id
        AND e.catalog_repository_id = NEW.catalog_repository_id
        AND e.repository_commit_sha = NEW.repository_commit_sha
    )
    THEN RAISE(ABORT, 'Curator verification must reference an evaluation run matching the exact repository and commit SHA')
  END;

  SELECT CASE
    WHEN NEW.decision = 'approved' AND NOT EXISTS (
      SELECT 1 FROM catalog_evaluation_runs e
      WHERE e.id = NEW.evaluation_run_id
        AND e.evaluation_status = 'completed'
    )
    THEN RAISE(ABORT, 'Curator approval requires a completed automated evaluation run')
  END;

  SELECT CASE
    WHEN NEW.decision = 'revoked' AND (
      NEW.supersedes_verification_id IS NULL
      OR NOT EXISTS (
        SELECT 1 FROM catalog_curator_verifications v
        WHERE v.id = NEW.supersedes_verification_id
          AND v.catalog_repository_id = NEW.catalog_repository_id
          AND v.decision = 'approved'
      )
    )
    THEN RAISE(ABORT, 'Revocation must reference an existing approved verification on the same repository')
  END;

  SELECT CASE
    WHEN NEW.decision = 'revoked' AND EXISTS (
      SELECT 1 FROM catalog_curator_verifications v
      WHERE v.supersedes_verification_id = NEW.supersedes_verification_id
        AND v.decision = 'revoked'
    )
    THEN RAISE(ABORT, 'Referenced verification has already been revoked')
  END;
END;

-- Immutability triggers: curator verification records are append-only historical evidence.
CREATE TRIGGER IF NOT EXISTS trg_catalog_verif_immutable_update
BEFORE UPDATE ON catalog_curator_verifications
BEGIN
  SELECT RAISE(ABORT, 'Catalog curator verification records are immutable and append-only');
END;

-- Preserve curator verification history against direct deletion while parent repository exists.
-- Deleting a catalog repository cascades cleanly via ON DELETE CASCADE.
CREATE TRIGGER IF NOT EXISTS trg_catalog_verif_immutable_delete
BEFORE DELETE ON catalog_curator_verifications
WHEN EXISTS (
  SELECT 1 FROM catalog_repositories r
  WHERE r.id = OLD.catalog_repository_id
)
BEGIN
  SELECT RAISE(ABORT, 'Catalog curator verification records cannot be deleted directly while the repository exists');
END;
