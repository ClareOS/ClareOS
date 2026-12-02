-- Phase C Integrity Closeout:
-- Strengthen database-level verification insert triggers with scalar/relational
-- eligibility invariants (without duplicating JSON schema parsing in SQL):
--   1. Approved verification must target the repository's current latest_commit_sha (non-null).
--   2. Approved verification cannot target an evaluation superseded by a newer completed evaluation.
--   3. Approved verification cannot target an archived/disabled repository or an evaluation whose
--      suggested_classification is 'deprecated' or 'not_deployable'.
--   4. Revoked verification must preserve the exact repository, commit SHA, and evaluation_run_id
--      of the referenced unrevoked approval.

DROP TRIGGER IF EXISTS trg_catalog_verif_validate_insert;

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
    WHEN NEW.decision = 'approved' AND NOT EXISTS (
      SELECT 1 FROM catalog_repositories r
      WHERE r.id = NEW.catalog_repository_id
        AND r.latest_commit_sha IS NOT NULL
        AND r.latest_commit_sha = NEW.repository_commit_sha
    )
    THEN RAISE(ABORT, 'Curator approval must reference the repository latest observed commit SHA')
  END;

  SELECT CASE
    WHEN NEW.decision = 'approved' AND NOT EXISTS (
      SELECT 1 FROM catalog_repositories r
      WHERE r.id = NEW.catalog_repository_id
        AND r.archived = 0
        AND r.disabled = 0
    )
    THEN RAISE(ABORT, 'Curator approval cannot be recorded for an archived or disabled repository')
  END;

  SELECT CASE
    WHEN NEW.decision = 'approved' AND EXISTS (
      SELECT 1 FROM catalog_evaluation_runs e
      WHERE e.id = NEW.evaluation_run_id
        AND e.suggested_classification IN ('deprecated', 'not_deployable')
    )
    THEN RAISE(ABORT, 'Curator approval cannot reference an ineligible repository classification')
  END;

  SELECT CASE
    WHEN NEW.decision = 'approved' AND EXISTS (
      SELECT 1
      FROM catalog_evaluation_runs e
      JOIN catalog_evaluation_runs e2
        ON e2.catalog_repository_id = e.catalog_repository_id
      WHERE e.id = NEW.evaluation_run_id
        AND e2.evaluation_status = 'completed'
        AND e2.id != e.id
        AND (
          COALESCE(e2.evaluated_at, e2.created_at) > COALESCE(e.evaluated_at, e.created_at)
          OR (
            COALESCE(e2.evaluated_at, e2.created_at) = COALESCE(e.evaluated_at, e.created_at)
            AND (
              e2.created_at > e.created_at
              OR (e2.created_at = e.created_at AND e2.rowid > e.rowid)
            )
          )
        )
    )
    THEN RAISE(ABORT, 'Curator approval cannot reference an evaluation superseded by a newer completed evaluation')
  END;

  SELECT CASE
    WHEN NEW.decision = 'revoked' AND (
      NEW.supersedes_verification_id IS NULL
      OR NOT EXISTS (
        SELECT 1 FROM catalog_curator_verifications v
        WHERE v.id = NEW.supersedes_verification_id
          AND v.catalog_repository_id = NEW.catalog_repository_id
          AND v.repository_commit_sha = NEW.repository_commit_sha
          AND v.evaluation_run_id = NEW.evaluation_run_id
          AND v.decision = 'approved'
      )
    )
    THEN RAISE(ABORT, 'Revocation must reference an existing approved verification on the same repository, commit SHA, and evaluation run')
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
