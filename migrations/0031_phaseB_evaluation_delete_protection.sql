-- Phase B Final Historical Evaluation Integrity Check:
-- Lifecycle policy:
--   1. Finalized catalog evaluation runs (evaluation_status != 'running') are immutable
--      historical evidence and cannot be deleted directly while their parent repository exists.
--   2. Deleting a catalog repository row explicitly cascades via ON DELETE CASCADE
--      (defined in 0029_phaseB_catalog_evaluation.sql) to remove that repository's complete
--      evaluation history, since catalog_evaluation_runs stores no duplicated repo identity.
--   3. If a non-finalized ('running') row is ever deleted directly while referenced by
--      catalog_repositories.latest_evaluation_id, clear/repoint latest_evaluation_id safely.

CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_immutable_delete
BEFORE DELETE ON catalog_evaluation_runs
WHEN OLD.evaluation_status != 'running'
  AND EXISTS (
    SELECT 1 FROM catalog_repositories r
    WHERE r.id = OLD.catalog_repository_id
  )
BEGIN
  SELECT RAISE(ABORT, 'Catalog evaluation runs cannot be deleted directly while the repository exists');
END;

CREATE TRIGGER IF NOT EXISTS trg_catalog_eval_clear_stale_pointer
AFTER DELETE ON catalog_evaluation_runs
WHEN EXISTS (
  SELECT 1 FROM catalog_repositories r
  WHERE r.latest_evaluation_id = OLD.id
)
BEGIN
  UPDATE catalog_repositories
  SET latest_evaluation_id = (
    SELECT e.id
    FROM catalog_evaluation_runs e
    WHERE e.catalog_repository_id = OLD.catalog_repository_id
    ORDER BY COALESCE(e.evaluated_at, e.created_at) DESC, e.created_at DESC
    LIMIT 1
  )
  WHERE latest_evaluation_id = OLD.id;
END;
