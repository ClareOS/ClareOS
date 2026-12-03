-- ClareOS Phase D: Final Integrity & Security Closeout
-- Closes database-level provenance, published template immutability, concurrency/idempotency,
-- and parent-deletion cascade gaps identified during the Phase D closeout audit.

-- 1. Idempotency key support for timeout/lost-response publish retries
ALTER TABLE catalog_template_promotion_candidates
  ADD COLUMN publish_idempotency_key TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_promo_publish_idem
  ON catalog_template_promotion_candidates(id, publish_idempotency_key)
  WHERE publish_idempotency_key IS NOT NULL;

-- 2. Refine version immutability trigger so parent catalog_repositories deletion (ON DELETE SET NULL
--    on catalog_repository_id) succeeds while ALL direct SQL updates remain strictly blocked.
DROP TRIGGER IF EXISTS trg_app_template_versions_immutable_update;

CREATE TRIGGER IF NOT EXISTS trg_app_template_versions_immutable_update
  BEFORE UPDATE ON application_template_versions
  WHEN NOT (
    NEW.catalog_repository_id IS NULL
    AND OLD.catalog_repository_id IS NOT NULL
    AND NOT EXISTS (
      SELECT 1 FROM catalog_repositories r
      WHERE r.id = OLD.catalog_repository_id
    )
    AND NEW.id = OLD.id
    AND NEW.template_id = OLD.template_id
    AND (NEW.organization_id IS OLD.organization_id)
    AND NEW.version_number = OLD.version_number
    AND NEW.changelog = OLD.changelog
    AND NEW.compatibility_requirements_json = OLD.compatibility_requirements_json
    AND NEW.blueprint_json = OLD.blueprint_json
    AND NEW.validation_json = OLD.validation_json
    AND NEW.checksum_sha256 = OLD.checksum_sha256
    AND NEW.is_published = OLD.is_published
    AND (NEW.published_by IS OLD.published_by)
    AND NEW.published_at = OLD.published_at
    AND NEW.created_at = OLD.created_at
    AND (NEW.source_commit_sha IS OLD.source_commit_sha)
    AND (NEW.evaluation_run_id IS OLD.evaluation_run_id)
    AND (NEW.verification_id IS OLD.verification_id)
    AND (NEW.promotion_candidate_id IS OLD.promotion_candidate_id)
    AND (NEW.policy_version IS OLD.policy_version)
    AND (NEW.validator_version IS OLD.validator_version)
    AND (NEW.build_classification IS OLD.build_classification)
    AND NEW.external_dependencies_json = OLD.external_dependencies_json
  )
  BEGIN
    SELECT RAISE(ABORT, 'Published application template versions are immutable and cannot be modified');
  END;

-- 3. Enforce platform_catalog provenance & continuity at INSERT time on application_templates
CREATE TRIGGER IF NOT EXISTS trg_app_templates_validate_platform_insert
  BEFORE INSERT ON application_templates
  WHEN NEW.source_type = 'platform_catalog'
  BEGIN
    SELECT CASE
      WHEN NEW.organization_id IS NOT NULL
        OR NEW.source_project_id IS NOT NULL
        OR NEW.status != 'published'
        OR NEW.latest_version_number != 1
        OR NEW.latest_version_id IS NULL
        OR NEW.catalog_repository_id IS NULL
        OR NEW.catalog_repo_full_name IS NULL
        OR NEW.latest_source_commit_sha IS NULL
        OR NEW.latest_evaluation_run_id IS NULL
        OR NEW.latest_verification_id IS NULL
        OR NEW.promotion_candidate_id IS NULL
        OR NEW.build_classification IS NULL
      THEN RAISE(ABORT, 'Platform catalog templates require published status v1 and complete immutable catalog provenance')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_repositories r
        WHERE r.id = NEW.catalog_repository_id
          AND r.repo_full_name = NEW.catalog_repo_full_name
          AND r.subdir_path = COALESCE(NEW.catalog_subdir_path, '')
          AND r.latest_commit_sha IS NOT NULL
          AND r.latest_commit_sha = NEW.latest_source_commit_sha
          AND r.archived = 0
          AND r.disabled = 0
      )
      THEN RAISE(ABORT, 'Platform catalog template must reference an active catalog repository at its exact latest commit SHA')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_evaluation_runs e
        WHERE e.id = NEW.latest_evaluation_run_id
          AND e.catalog_repository_id = NEW.catalog_repository_id
          AND e.repository_commit_sha = NEW.latest_source_commit_sha
          AND e.evaluation_status = 'completed'
          AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
      )
      THEN RAISE(ABORT, 'Platform catalog template must reference a completed eligible evaluation run on the exact commit SHA')
    END;
    SELECT CASE
      WHEN EXISTS (
        SELECT 1
        FROM catalog_evaluation_runs e
        JOIN catalog_evaluation_runs e2
          ON e2.catalog_repository_id = e.catalog_repository_id
        WHERE e.id = NEW.latest_evaluation_run_id
          AND e2.evaluation_status = 'completed'
          AND e2.id != e.id
          AND (
            COALESCE(e2.evaluated_at, e2.created_at) > COALESCE(e.evaluated_at, e.created_at)
            OR (
              COALESCE(e2.evaluated_at, e2.created_at) = COALESCE(e.evaluated_at, e.created_at)
              AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
            )
          )
      )
      THEN RAISE(ABORT, 'Platform catalog template cannot reference a superseded evaluation run')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_curator_verifications v
        WHERE v.id = NEW.latest_verification_id
          AND v.catalog_repository_id = NEW.catalog_repository_id
          AND v.repository_commit_sha = NEW.latest_source_commit_sha
          AND v.evaluation_run_id = NEW.latest_evaluation_run_id
          AND v.decision = 'approved'
      )
      OR EXISTS (
        SELECT 1 FROM catalog_curator_verifications rev
        WHERE rev.supersedes_verification_id = NEW.latest_verification_id
          AND rev.decision = 'revoked'
      )
      OR EXISTS (
        SELECT 1
        FROM catalog_curator_verifications v
        JOIN catalog_curator_verifications v2
          ON v2.catalog_repository_id = v.catalog_repository_id
        WHERE v.id = NEW.latest_verification_id
          AND v2.id != v.id
          AND (
            v2.supersedes_verification_id = v.id
            OR v2.verified_at > v.verified_at
            OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
          )
      )
      THEN RAISE(ABORT, 'Platform catalog template requires a current unrevoked Phase C curator approval')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_template_promotion_candidates c
        WHERE c.id = NEW.promotion_candidate_id
          AND c.catalog_repository_id = NEW.catalog_repository_id
          AND c.source_commit_sha = NEW.latest_source_commit_sha
          AND c.evaluation_run_id = NEW.latest_evaluation_run_id
          AND c.verification_id = NEW.latest_verification_id
          AND c.promotion_mode = 'create_new'
          AND c.lifecycle_status = 'ready_for_review'
      )
      THEN RAISE(ABORT, 'Platform catalog template requires a ready_for_review create_new promotion candidate')
    END;
  END;

-- 4. Protect published platform_catalog application_templates from arbitrary metadata/provenance/archive mutations
CREATE TRIGGER IF NOT EXISTS trg_app_templates_protect_platform_update
  BEFORE UPDATE ON application_templates
  WHEN OLD.source_type = 'platform_catalog'
    AND NEW.source_type = OLD.source_type
    AND (NEW.organization_id IS OLD.organization_id)
  BEGIN
    SELECT CASE
      WHEN NOT (
        -- Path A: SQLite ON DELETE SET NULL when parent catalog_repositories row is deleted
        (
          NEW.catalog_repository_id IS NULL
          AND OLD.catalog_repository_id IS NOT NULL
          AND NOT EXISTS (
            SELECT 1 FROM catalog_repositories r
            WHERE r.id = OLD.catalog_repository_id
          )
          AND NEW.id = OLD.id
          AND (NEW.organization_id IS OLD.organization_id)
          AND NEW.source_type = OLD.source_type
          AND NEW.slug = OLD.slug
          AND NEW.name = OLD.name
          AND NEW.description = OLD.description
          AND NEW.category = OLD.category
          AND NEW.application_type = OLD.application_type
          AND NEW.status = OLD.status
          AND (NEW.source_project_id IS OLD.source_project_id)
          AND (NEW.catalog_repo_full_name IS OLD.catalog_repo_full_name)
          AND (NEW.catalog_subdir_path IS OLD.catalog_subdir_path)
          AND (NEW.latest_source_commit_sha IS OLD.latest_source_commit_sha)
          AND (NEW.latest_evaluation_run_id IS OLD.latest_evaluation_run_id)
          AND (NEW.latest_verification_id IS OLD.latest_verification_id)
          AND (NEW.promotion_candidate_id IS OLD.promotion_candidate_id)
          AND (NEW.build_classification IS OLD.build_classification)
          AND NEW.latest_version_number = OLD.latest_version_number
          AND (NEW.latest_version_id IS OLD.latest_version_id)
          AND NEW.preview_compatible = OLD.preview_compatible
          AND (NEW.created_by IS OLD.created_by)
          AND (NEW.updated_by IS OLD.updated_by)
          AND (NEW.archived_at IS OLD.archived_at)
          AND NEW.created_at = OLD.created_at
          AND NEW.updated_at = OLD.updated_at
        )
        OR
        -- Path B: Controlled archive / restore transition (must not alter metadata, versions, or provenance)
        (
          NEW.status IN ('published', 'archived')
          AND NEW.status != OLD.status
          AND (NEW.status != 'archived' OR NEW.archived_at IS NOT NULL)
          AND (NEW.status != 'published' OR NEW.archived_at IS NULL)
          AND NEW.id = OLD.id
          AND (NEW.organization_id IS OLD.organization_id)
          AND NEW.source_type = OLD.source_type
          AND NEW.slug = OLD.slug
          AND NEW.name = OLD.name
          AND NEW.description = OLD.description
          AND NEW.category = OLD.category
          AND NEW.application_type = OLD.application_type
          AND (NEW.source_project_id IS OLD.source_project_id)
          AND (NEW.catalog_repository_id IS OLD.catalog_repository_id)
          AND (NEW.catalog_repo_full_name IS OLD.catalog_repo_full_name)
          AND (NEW.catalog_subdir_path IS OLD.catalog_subdir_path)
          AND (NEW.latest_source_commit_sha IS OLD.latest_source_commit_sha)
          AND (NEW.latest_evaluation_run_id IS OLD.latest_evaluation_run_id)
          AND (NEW.latest_verification_id IS OLD.latest_verification_id)
          AND (NEW.promotion_candidate_id IS OLD.promotion_candidate_id)
          AND (NEW.build_classification IS OLD.build_classification)
          AND NEW.latest_version_number = OLD.latest_version_number
          AND (NEW.latest_version_id IS OLD.latest_version_id)
          AND NEW.preview_compatible = OLD.preview_compatible
          AND (NEW.created_by IS OLD.created_by)
          AND NEW.created_at = OLD.created_at
        )
        OR
        -- Path C: Authorized new_version advance from an active published template + valid new version + ready_for_review candidate
        (
          OLD.status = 'published'
          AND NEW.status = 'published'
          AND NEW.id = OLD.id
          AND (NEW.organization_id IS OLD.organization_id)
          AND NEW.source_type = OLD.source_type
          AND NEW.slug = OLD.slug
          AND (NEW.source_project_id IS OLD.source_project_id)
          AND NEW.catalog_repository_id IS NOT NULL
          AND (NEW.catalog_repository_id IS OLD.catalog_repository_id)
          AND (NEW.catalog_repo_full_name IS OLD.catalog_repo_full_name)
          AND (NEW.catalog_subdir_path IS OLD.catalog_subdir_path)
          AND (NEW.archived_at IS OLD.archived_at)
          AND (NEW.created_by IS OLD.created_by)
          AND NEW.created_at = OLD.created_at
          AND NEW.latest_version_number = OLD.latest_version_number + 1
          AND NEW.latest_version_id IS NOT NULL
          AND (NEW.latest_version_id IS NOT OLD.latest_version_id)
          AND NEW.latest_source_commit_sha IS NOT NULL
          AND NEW.latest_evaluation_run_id IS NOT NULL
          AND NEW.latest_verification_id IS NOT NULL
          AND NEW.promotion_candidate_id IS NOT NULL
          AND (NEW.promotion_candidate_id IS NOT OLD.promotion_candidate_id)
          AND EXISTS (
            SELECT 1 FROM application_template_versions v
            WHERE v.id = NEW.latest_version_id
              AND v.template_id = NEW.id
              AND v.version_number = NEW.latest_version_number
              AND v.catalog_repository_id = NEW.catalog_repository_id
              AND v.source_commit_sha = NEW.latest_source_commit_sha
              AND v.evaluation_run_id = NEW.latest_evaluation_run_id
              AND v.verification_id = NEW.latest_verification_id
              AND v.promotion_candidate_id = NEW.promotion_candidate_id
          )
          AND EXISTS (
            SELECT 1 FROM catalog_template_promotion_candidates c
            WHERE c.id = NEW.promotion_candidate_id
              AND c.promotion_mode = 'new_version'
              AND c.target_template_id = NEW.id
              AND c.lifecycle_status = 'ready_for_review'
              AND c.catalog_repository_id = NEW.catalog_repository_id
              AND c.source_commit_sha = NEW.latest_source_commit_sha
              AND c.evaluation_run_id = NEW.latest_evaluation_run_id
              AND c.verification_id = NEW.latest_verification_id
          )
        )
      )
      THEN RAISE(ABORT, 'Published platform catalog templates are immutable except for controlled archival or authorized version promotion')
    END;
  END;

-- 5. Enforce provenance, status, and version continuity at INSERT time on application_template_versions
CREATE TRIGGER IF NOT EXISTS trg_app_template_versions_validate_platform_insert
  BEFORE INSERT ON application_template_versions
  WHEN EXISTS (
    SELECT 1 FROM application_templates t
    WHERE t.id = NEW.template_id
      AND t.source_type = 'platform_catalog'
  )
  BEGIN
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM application_templates t
        WHERE t.id = NEW.template_id
          AND t.source_type = 'platform_catalog'
          AND t.status = 'published'
          AND t.catalog_repository_id IS NOT NULL
          AND t.catalog_repository_id = NEW.catalog_repository_id
      )
      THEN RAISE(ABORT, 'Cannot insert version into an archived or repository-mismatched platform catalog template')
    END;
    SELECT CASE
      WHEN NEW.organization_id IS NOT NULL
        OR NEW.is_published != 1
        OR NEW.catalog_repository_id IS NULL
        OR NEW.source_commit_sha IS NULL
        OR NEW.evaluation_run_id IS NULL
        OR NEW.verification_id IS NULL
        OR NEW.promotion_candidate_id IS NULL
        OR NEW.policy_version IS NULL
        OR NEW.validator_version IS NULL
        OR NEW.build_classification IS NULL
      THEN RAISE(ABORT, 'Platform catalog template versions require complete published catalog provenance fields')
    END;
    SELECT CASE
      WHEN NOT (
        (
          NEW.version_number = 1
          AND EXISTS (
            SELECT 1 FROM application_templates t
            WHERE t.id = NEW.template_id
              AND t.latest_version_number = 1
              AND t.latest_version_id = NEW.id
          )
          AND NOT EXISTS (
            SELECT 1 FROM application_template_versions v0
            WHERE v0.template_id = NEW.template_id
          )
        )
        OR (
          EXISTS (
            SELECT 1 FROM application_templates t
            WHERE t.id = NEW.template_id
              AND NEW.version_number = t.latest_version_number + 1
          )
          AND EXISTS (
            SELECT 1 FROM application_template_versions v0
            JOIN application_templates t ON t.id = v0.template_id
            WHERE v0.template_id = NEW.template_id
              AND v0.version_number = t.latest_version_number
          )
        )
      )
      THEN RAISE(ABORT, 'Platform catalog template version number must strictly match initial v1 or next +1 sequence')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_template_promotion_candidates c
        WHERE c.id = NEW.promotion_candidate_id
          AND c.catalog_repository_id = NEW.catalog_repository_id
          AND c.source_commit_sha = NEW.source_commit_sha
          AND c.evaluation_run_id = NEW.evaluation_run_id
          AND c.verification_id = NEW.verification_id
          AND c.lifecycle_status = 'ready_for_review'
          AND (
            (NEW.version_number = 1 AND c.promotion_mode = 'create_new')
            OR (NEW.version_number > 1 AND c.promotion_mode = 'new_version' AND c.target_template_id = NEW.template_id)
          )
      )
      THEN RAISE(ABORT, 'Platform catalog template version must reference a matching ready_for_review promotion candidate')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_repositories r
        WHERE r.id = NEW.catalog_repository_id
          AND r.latest_commit_sha IS NOT NULL
          AND r.latest_commit_sha = NEW.source_commit_sha
          AND r.archived = 0
          AND r.disabled = 0
      )
      THEN RAISE(ABORT, 'Platform catalog template version requires an active repository matching source_commit_sha')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_evaluation_runs e
        WHERE e.id = NEW.evaluation_run_id
          AND e.catalog_repository_id = NEW.catalog_repository_id
          AND e.repository_commit_sha = NEW.source_commit_sha
          AND e.evaluation_status = 'completed'
          AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
      )
      OR EXISTS (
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
              AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
            )
          )
      )
      THEN RAISE(ABORT, 'Platform catalog template version requires a current non-superseded eligible evaluation run')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_curator_verifications v
        WHERE v.id = NEW.verification_id
          AND v.catalog_repository_id = NEW.catalog_repository_id
          AND v.repository_commit_sha = NEW.source_commit_sha
          AND v.evaluation_run_id = NEW.evaluation_run_id
          AND v.decision = 'approved'
      )
      OR EXISTS (
        SELECT 1 FROM catalog_curator_verifications rev
        WHERE rev.supersedes_verification_id = NEW.verification_id
          AND rev.decision = 'revoked'
      )
      OR EXISTS (
        SELECT 1
        FROM catalog_curator_verifications v
        JOIN catalog_curator_verifications v2
          ON v2.catalog_repository_id = v.catalog_repository_id
        WHERE v.id = NEW.verification_id
          AND v2.id != v.id
          AND (
            v2.supersedes_verification_id = v.id
            OR v2.verified_at > v.verified_at
            OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
          )
      )
      THEN RAISE(ABORT, 'Platform catalog template version requires a current unrevoked Phase C curator approval')
    END;
  END;

-- 6. Strengthen candidate insert/update validation & lock target_template_id/parent_version_id/published linkage
DROP TRIGGER IF EXISTS trg_catalog_promo_validate_insert;

CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_validate_insert
  BEFORE INSERT ON catalog_template_promotion_candidates
  BEGIN
    SELECT CASE
      WHEN NEW.lifecycle_status = 'published'
      THEN RAISE(ABORT, 'Promotion candidates cannot be inserted directly in published state')
    END;
    SELECT CASE
      WHEN NEW.lifecycle_status NOT IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review')
      THEN RAISE(ABORT, 'Promotion candidates must start in an initial pre-review lifecycle status')
    END;
    SELECT CASE
      WHEN NEW.promotion_mode = 'create_new' AND (
        NEW.target_template_id IS NOT NULL
        OR EXISTS (
          SELECT 1 FROM application_templates t
          WHERE t.source_type = 'platform_catalog'
            AND t.catalog_repository_id = NEW.catalog_repository_id
        )
      )
      THEN RAISE(ABORT, 'create_new promotion candidate cannot be created when a platform catalog template already exists for this repository')
    END;
    SELECT CASE
      WHEN NEW.promotion_mode = 'new_version' AND (
        NEW.target_template_id IS NULL
        OR NOT EXISTS (
          SELECT 1 FROM application_templates t
          WHERE t.id = NEW.target_template_id
            AND t.source_type = 'platform_catalog'
            AND t.catalog_repository_id = NEW.catalog_repository_id
        )
      )
      THEN RAISE(ABORT, 'new_version promotion candidate must target the existing platform catalog template for this repository')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_repositories r
        WHERE r.id = NEW.catalog_repository_id
          AND r.repo_full_name = NEW.repo_full_name
          AND r.subdir_path = NEW.subdir_path
          AND r.latest_commit_sha IS NOT NULL
          AND r.latest_commit_sha = NEW.source_commit_sha
          AND r.archived = 0
          AND r.disabled = 0
      )
      THEN RAISE(ABORT, 'Promotion candidate must target an active, non-archived repository at its exact latest commit SHA')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_evaluation_runs e
        WHERE e.id = NEW.evaluation_run_id
          AND e.catalog_repository_id = NEW.catalog_repository_id
          AND e.repository_commit_sha = NEW.source_commit_sha
          AND e.evaluation_status = 'completed'
          AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
      )
      THEN RAISE(ABORT, 'Promotion candidate must reference a completed, eligible evaluation run on the exact commit SHA')
    END;
    SELECT CASE
      WHEN EXISTS (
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
              AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
            )
          )
      )
      THEN RAISE(ABORT, 'Promotion candidate cannot reference a superseded evaluation run')
    END;
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_curator_verifications v
        WHERE v.id = NEW.verification_id
          AND v.catalog_repository_id = NEW.catalog_repository_id
          AND v.repository_commit_sha = NEW.source_commit_sha
          AND v.evaluation_run_id = NEW.evaluation_run_id
          AND v.decision = 'approved'
      )
      THEN RAISE(ABORT, 'Promotion candidate requires an approved Phase C curator verification matching repository, commit SHA, and evaluation run')
    END;
    SELECT CASE
      WHEN EXISTS (
        SELECT 1 FROM catalog_curator_verifications v2
        WHERE v2.supersedes_verification_id = NEW.verification_id
          AND v2.decision = 'revoked'
      )
      OR EXISTS (
        SELECT 1
        FROM catalog_curator_verifications v
        JOIN catalog_curator_verifications v2
          ON v2.catalog_repository_id = v.catalog_repository_id
        WHERE v.id = NEW.verification_id
          AND v2.id != v.id
          AND (
            v2.supersedes_verification_id = v.id
            OR v2.verified_at > v.verified_at
            OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
          )
      )
      THEN RAISE(ABORT, 'Promotion candidate cannot reference a revoked or superseded curator approval')
    END;
  END;

DROP TRIGGER IF EXISTS trg_catalog_promo_validate_update;

CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_validate_update
  BEFORE UPDATE ON catalog_template_promotion_candidates
  BEGIN
    SELECT CASE
      WHEN NEW.id != OLD.id
        OR NEW.catalog_repository_id != OLD.catalog_repository_id
        OR NEW.repo_full_name != OLD.repo_full_name
        OR NEW.subdir_path != OLD.subdir_path
        OR NEW.source_commit_sha != OLD.source_commit_sha
        OR NEW.evaluation_run_id != OLD.evaluation_run_id
        OR NEW.verification_id != OLD.verification_id
        OR NEW.promotion_mode != OLD.promotion_mode
        OR (NEW.target_template_id IS NOT OLD.target_template_id)
        OR (NEW.parent_version_id IS NOT OLD.parent_version_id)
        OR NEW.policy_version != OLD.policy_version
        OR NEW.created_by != OLD.created_by
        OR NEW.created_by_snapshot_json != OLD.created_by_snapshot_json
        OR NEW.created_at != OLD.created_at
        OR (OLD.publish_idempotency_key IS NOT NULL AND (NEW.publish_idempotency_key IS NOT OLD.publish_idempotency_key))
      THEN RAISE(ABORT, 'Promotion candidate immutable source provenance fields cannot be modified')
    END;
    SELECT CASE
      WHEN OLD.lifecycle_status IN ('published', 'rejected', 'withdrawn', 'stale')
      THEN RAISE(ABORT, 'Terminal promotion candidates (published, rejected, withdrawn, stale) are immutable')
    END;
    SELECT CASE
      WHEN NEW.lifecycle_status = 'published' AND OLD.lifecycle_status != 'ready_for_review'
      THEN RAISE(ABORT, 'Promotion candidate can only be published from ready_for_review status')
    END;
    SELECT CASE
      WHEN (OLD.lifecycle_status = 'candidate_created' AND NEW.lifecycle_status NOT IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
        OR (OLD.lifecycle_status = 'validation_pending' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
        OR (OLD.lifecycle_status = 'validation_failed' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
        OR (OLD.lifecycle_status = 'ready_for_review' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale', 'published'))
        OR (OLD.lifecycle_status = 'changes_requested' AND NEW.lifecycle_status NOT IN ('validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested', 'rejected', 'withdrawn', 'stale'))
      THEN RAISE(ABORT, 'Invalid promotion candidate lifecycle transition')
    END;
    SELECT CASE
      WHEN NEW.lifecycle_status = 'published' AND (
        NEW.published_template_id IS NULL
        OR TRIM(NEW.published_template_id) = ''
        OR NEW.published_template_version_id IS NULL
        OR TRIM(NEW.published_template_version_id) = ''
        OR NEW.published_version_number IS NULL
        OR NEW.published_version_number < 1
        OR NEW.reviewed_by IS NULL
        OR TRIM(NEW.reviewed_by) = ''
        OR NEW.published_at IS NULL
        OR TRIM(NEW.published_at) = ''
        OR (NEW.promotion_mode = 'new_version' AND (NEW.target_template_id IS NULL OR NEW.published_template_id IS NOT NEW.target_template_id))
      )
      THEN RAISE(ABORT, 'Publishing a promotion candidate requires valid published template ID, version ID, version number, published_at, and reviewer identity')
    END;
    SELECT CASE
      WHEN NEW.lifecycle_status = 'published' AND NOT EXISTS (
        SELECT 1 FROM catalog_repositories r
        WHERE r.id = NEW.catalog_repository_id
          AND r.repo_full_name = NEW.repo_full_name
          AND r.subdir_path = NEW.subdir_path
          AND r.latest_commit_sha IS NOT NULL
          AND r.latest_commit_sha = NEW.source_commit_sha
          AND r.archived = 0
          AND r.disabled = 0
      )
      THEN RAISE(ABORT, 'Cannot publish promotion candidate when repository commit changed or repository is archived/disabled')
    END;
    SELECT CASE
      WHEN NEW.lifecycle_status = 'published' AND NOT EXISTS (
        SELECT 1 FROM catalog_evaluation_runs e
        WHERE e.id = NEW.evaluation_run_id
          AND e.catalog_repository_id = NEW.catalog_repository_id
          AND e.repository_commit_sha = NEW.source_commit_sha
          AND e.evaluation_status = 'completed'
          AND e.suggested_classification NOT IN ('deprecated', 'not_deployable')
      )
      THEN RAISE(ABORT, 'Cannot publish promotion candidate without a completed eligible evaluation run matching exact commit SHA')
    END;
    SELECT CASE
      WHEN NEW.lifecycle_status = 'published' AND (
        NOT EXISTS (
          SELECT 1 FROM catalog_curator_verifications v
          WHERE v.id = NEW.verification_id
            AND v.catalog_repository_id = NEW.catalog_repository_id
            AND v.repository_commit_sha = NEW.source_commit_sha
            AND v.evaluation_run_id = NEW.evaluation_run_id
            AND v.decision = 'approved'
        )
        OR EXISTS (
          SELECT 1 FROM catalog_curator_verifications rev
          WHERE rev.supersedes_verification_id = NEW.verification_id
            AND rev.decision = 'revoked'
        )
        OR EXISTS (
          SELECT 1
          FROM catalog_curator_verifications v
          JOIN catalog_curator_verifications v2
            ON v2.catalog_repository_id = v.catalog_repository_id
          WHERE v.id = NEW.verification_id
            AND v2.id != v.id
            AND (
              v2.supersedes_verification_id = v.id
              OR v2.verified_at > v.verified_at
              OR (v2.verified_at = v.verified_at AND v2.rowid > v.rowid)
            )
        )
      )
      THEN RAISE(ABORT, 'Cannot publish promotion candidate because curator approval was revoked or superseded')
    END;
    SELECT CASE
      WHEN NEW.lifecycle_status = 'published' AND EXISTS (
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
              AND (e2.created_at > e.created_at OR (e2.created_at = e.created_at AND e2.rowid > e.rowid))
            )
          )
      )
      THEN RAISE(ABORT, 'Cannot publish promotion candidate because evaluation was superseded by a newer completed evaluation')
    END;
    SELECT CASE
      WHEN NEW.lifecycle_status = 'published' AND (
        NOT EXISTS (
          SELECT 1 FROM application_templates t
          WHERE t.id = NEW.published_template_id
            AND t.source_type = 'platform_catalog'
            AND t.organization_id IS NULL
            AND t.status = 'published'
            AND t.catalog_repository_id = NEW.catalog_repository_id
            AND (t.catalog_repo_full_name IS NEW.repo_full_name)
            AND (COALESCE(t.catalog_subdir_path, '') = NEW.subdir_path)
            AND (t.latest_version_id IS NEW.published_template_version_id)
            AND t.latest_version_number = NEW.published_version_number
            AND (t.promotion_candidate_id IS NEW.id)
            AND (t.latest_source_commit_sha IS NEW.source_commit_sha)
            AND (t.latest_evaluation_run_id IS NEW.evaluation_run_id)
            AND (t.latest_verification_id IS NEW.verification_id)
        )
        OR NOT EXISTS (
          SELECT 1 FROM application_template_versions vrow
          WHERE vrow.id = NEW.published_template_version_id
            AND vrow.template_id = NEW.published_template_id
            AND vrow.organization_id IS NULL
            AND vrow.version_number = NEW.published_version_number
            AND vrow.is_published = 1
            AND vrow.catalog_repository_id = NEW.catalog_repository_id
            AND (vrow.source_commit_sha IS NEW.source_commit_sha)
            AND (vrow.evaluation_run_id IS NEW.evaluation_run_id)
            AND (vrow.verification_id IS NEW.verification_id)
            AND (vrow.promotion_candidate_id IS NEW.id)
        )
      )
      THEN RAISE(ABORT, 'Cannot publish promotion candidate without matching backed platform template and version records')
    END;
  END;

-- 7. Ensure promotion event delete trigger allows parent repository cascade deletion AND ensure
--    transition events cannot be written if candidate state transition conflicted concurrently.
DROP TRIGGER IF EXISTS trg_catalog_promo_events_immutable_delete;

CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_events_immutable_delete
  BEFORE DELETE ON catalog_template_promotion_events
  WHEN EXISTS (
    SELECT 1 FROM catalog_template_promotion_candidates c
    WHERE c.id = OLD.candidate_id
  ) AND EXISTS (
    SELECT 1 FROM catalog_repositories r
    WHERE r.id = OLD.catalog_repository_id
  )
  BEGIN
    SELECT RAISE(ABORT, 'Promotion audit events cannot be deleted while the candidate and repository exist');
  END;

CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_events_validate_insert
  BEFORE INSERT ON catalog_template_promotion_events
  WHEN NEW.event_type IN (
    'candidate_published',
    'candidate_changes_requested',
    'candidate_rejected',
    'candidate_withdrawn',
    'candidate_invalidated'
  )
  BEGIN
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM catalog_template_promotion_candidates c
        WHERE c.id = NEW.candidate_id
          AND c.catalog_repository_id = NEW.catalog_repository_id
          AND c.lifecycle_status = NEW.to_status
      )
      THEN RAISE(ABORT, 'Promotion lifecycle event rejected because candidate state did not match target transition')
    END;
  END;
