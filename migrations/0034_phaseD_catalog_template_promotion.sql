-- ClareOS Phase D: Verified Repository to Application Template Promotion
-- Extends Phase 2I application_templates / application_template_versions with platform_catalog provenance
-- and adds auditable promotion candidate workflow + DB integrity triggers.

-- 1. Rebuild application_templates to support 'platform_catalog' source_type and catalog provenance
-- Preserve dependent rows and FK links in application_template_versions, application_template_update_proposals,
-- and worker_projects even when SQLite/D1 executes this migration inside a transaction with PRAGMA foreign_keys = ON
-- (where PRAGMA foreign_keys = OFF is a no-op and ON DELETE CASCADE / ON DELETE SET NULL fire on DROP TABLE).
CREATE TABLE _mig0034_expected_counts (
  metric TEXT PRIMARY KEY,
  expected_count INTEGER NOT NULL
);

INSERT INTO _mig0034_expected_counts (metric, expected_count)
SELECT 'templates', COUNT(*) FROM application_templates;
INSERT INTO _mig0034_expected_counts (metric, expected_count)
SELECT 'versions', COUNT(*) FROM application_template_versions;
INSERT INTO _mig0034_expected_counts (metric, expected_count)
SELECT 'proposals', COUNT(*) FROM application_template_update_proposals;
INSERT INTO _mig0034_expected_counts (metric, expected_count)
SELECT 'project_refs', COUNT(*) FROM worker_projects WHERE template_id IS NOT NULL OR template_version_id IS NOT NULL;

CREATE TABLE _mig0034_template_versions_backup AS
  SELECT
    id, template_id, organization_id, version_number, changelog,
    compatibility_requirements_json, blueprint_json, validation_json,
    checksum_sha256, is_published, published_by, published_at, created_at
  FROM application_template_versions;

CREATE TABLE _mig0034_template_proposals_backup AS
  SELECT
    id, organization_id, project_id, template_id, from_version_id, to_version_id,
    status, diff_json, conflicts_json, resolution_choices_json,
    confirmation_digest, applied_by, applied_at, created_by, created_at, updated_at
  FROM application_template_update_proposals;

CREATE TABLE _mig0034_project_template_refs_backup AS
  SELECT id AS project_id, template_id, template_version_id
  FROM worker_projects
  WHERE template_id IS NOT NULL OR template_version_id IS NOT NULL;

CREATE TABLE application_templates_new (
  id TEXT PRIMARY KEY,
  organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
  source_type TEXT NOT NULL CHECK (source_type IN ('builtin', 'organization', 'platform_catalog')),
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'api',
  application_type TEXT NOT NULL DEFAULT 'worker-api',
  status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('draft', 'published', 'archived')),
  source_project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
  catalog_repository_id TEXT REFERENCES catalog_repositories(id) ON DELETE SET NULL,
  catalog_repo_full_name TEXT,
  catalog_subdir_path TEXT,
  latest_source_commit_sha TEXT,
  latest_evaluation_run_id TEXT,
  latest_verification_id TEXT,
  promotion_candidate_id TEXT,
  build_classification TEXT,
  latest_version_number INTEGER NOT NULL DEFAULT 1,
  latest_version_id TEXT,
  preview_compatible INTEGER NOT NULL DEFAULT 1,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  archived_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CHECK (
    (source_type = 'organization' AND organization_id IS NOT NULL)
    OR (source_type IN ('builtin', 'platform_catalog') AND organization_id IS NULL)
  )
);

INSERT INTO application_templates_new (
  id, organization_id, source_type, slug, name, description,
  category, application_type, status, source_project_id,
  latest_version_number, latest_version_id, preview_compatible,
  created_by, updated_by, archived_at, created_at, updated_at
)
SELECT
  id, organization_id, source_type, slug, name, description,
  category, application_type, status, source_project_id,
  latest_version_number, latest_version_id, preview_compatible,
  created_by, updated_by, archived_at, created_at, updated_at
FROM application_templates;

CREATE TABLE _mig0034_verify_integrity (
  check_name TEXT PRIMARY KEY,
  expected_count INTEGER NOT NULL,
  actual_count INTEGER NOT NULL,
  CHECK (actual_count = expected_count)
);

INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
SELECT 'pre_drop_templates', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'templates'), (SELECT COUNT(*) FROM application_templates_new);

DROP TABLE application_templates;
ALTER TABLE application_templates_new RENAME TO application_templates;

INSERT INTO application_template_versions (
  id, template_id, organization_id, version_number, changelog,
  compatibility_requirements_json, blueprint_json, validation_json,
  checksum_sha256, is_published, published_by, published_at, created_at
)
SELECT
  b.id, b.template_id, b.organization_id, b.version_number, b.changelog,
  b.compatibility_requirements_json, b.blueprint_json, b.validation_json,
  b.checksum_sha256, b.is_published, b.published_by, b.published_at, b.created_at
FROM _mig0034_template_versions_backup b
WHERE NOT EXISTS (
  SELECT 1 FROM application_template_versions existing WHERE existing.id = b.id
);

INSERT INTO application_template_update_proposals (
  id, organization_id, project_id, template_id, from_version_id, to_version_id,
  status, diff_json, conflicts_json, resolution_choices_json,
  confirmation_digest, applied_by, applied_at, created_by, created_at, updated_at
)
SELECT
  b.id, b.organization_id, b.project_id, b.template_id, b.from_version_id, b.to_version_id,
  b.status, b.diff_json, b.conflicts_json, b.resolution_choices_json,
  b.confirmation_digest, b.applied_by, b.applied_at, b.created_by, b.created_at, b.updated_at
FROM _mig0034_template_proposals_backup b
WHERE NOT EXISTS (
  SELECT 1 FROM application_template_update_proposals existing WHERE existing.id = b.id
);

UPDATE worker_projects
SET
  template_id = COALESCE(
    worker_projects.template_id,
    (SELECT b.template_id FROM _mig0034_project_template_refs_backup b WHERE b.project_id = worker_projects.id)
  ),
  template_version_id = COALESCE(
    worker_projects.template_version_id,
    (SELECT b.template_version_id FROM _mig0034_project_template_refs_backup b WHERE b.project_id = worker_projects.id)
  )
WHERE EXISTS (
  SELECT 1 FROM _mig0034_project_template_refs_backup b WHERE b.project_id = worker_projects.id
);

INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
SELECT 'templates_count', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'templates'), (SELECT COUNT(*) FROM application_templates);
INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
SELECT 'versions_count', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'versions'), (SELECT COUNT(*) FROM application_template_versions);
INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
SELECT 'proposals_count', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'proposals'), (SELECT COUNT(*) FROM application_template_update_proposals);
INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
SELECT 'project_refs_count', (SELECT expected_count FROM _mig0034_expected_counts WHERE metric = 'project_refs'), (SELECT COUNT(*) FROM worker_projects WHERE template_id IS NOT NULL OR template_version_id IS NOT NULL);
INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
SELECT 'orphan_versions', 0, (SELECT COUNT(*) FROM application_template_versions v WHERE NOT EXISTS (SELECT 1 FROM application_templates t WHERE t.id = v.template_id));
INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
SELECT 'orphan_proposals', 0, (
  SELECT COUNT(*) FROM application_template_update_proposals p
  WHERE NOT EXISTS (SELECT 1 FROM application_templates t WHERE t.id = p.template_id)
     OR NOT EXISTS (SELECT 1 FROM application_template_versions tv WHERE tv.id = p.to_version_id)
     OR (p.from_version_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM application_template_versions fv WHERE fv.id = p.from_version_id))
);
INSERT INTO _mig0034_verify_integrity (check_name, expected_count, actual_count)
SELECT 'orphan_project_refs', 0, (
  SELECT COUNT(*) FROM worker_projects wp
  WHERE (wp.template_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM application_templates t WHERE t.id = wp.template_id))
     OR (wp.template_version_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM application_template_versions v WHERE v.id = wp.template_version_id))
);

DROP TABLE _mig0034_verify_integrity;
DROP TABLE _mig0034_expected_counts;
DROP TABLE _mig0034_project_template_refs_backup;
DROP TABLE _mig0034_template_proposals_backup;
DROP TABLE _mig0034_template_versions_backup;

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_builtin_slug
  ON application_templates(slug)
  WHERE source_type = 'builtin';

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_platform_catalog_slug
  ON application_templates(slug)
  WHERE source_type = 'platform_catalog';

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_platform_catalog_repo
  ON application_templates(catalog_repository_id)
  WHERE source_type = 'platform_catalog' AND catalog_repository_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_org_slug
  ON application_templates(organization_id, slug)
  WHERE organization_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_app_templates_org_status
  ON application_templates(organization_id, status, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_app_templates_source_status
  ON application_templates(source_type, status, updated_at DESC);

-- Prevent changing template source_type or deleting platform/built-in templates directly
CREATE TRIGGER IF NOT EXISTS trg_app_templates_immutable_source_type
  BEFORE UPDATE ON application_templates
  WHEN NEW.source_type != OLD.source_type
    OR (NEW.organization_id IS NOT OLD.organization_id)
  BEGIN
    SELECT RAISE(ABORT, 'Template source_type and organization ownership cannot be mutated');
  END;

CREATE TRIGGER IF NOT EXISTS trg_app_templates_protect_platform_delete
  BEFORE DELETE ON application_templates
  WHEN OLD.source_type IN ('builtin', 'platform_catalog')
  BEGIN
    SELECT RAISE(ABORT, 'Built-in and platform-curated catalog templates cannot be deleted; archive them instead');
  END;

-- 2. Extend application_template_versions with catalog provenance & immutability triggers
ALTER TABLE application_template_versions
  ADD COLUMN catalog_repository_id TEXT REFERENCES catalog_repositories(id) ON DELETE SET NULL;

ALTER TABLE application_template_versions
  ADD COLUMN source_commit_sha TEXT;

ALTER TABLE application_template_versions
  ADD COLUMN evaluation_run_id TEXT;

ALTER TABLE application_template_versions
  ADD COLUMN verification_id TEXT;

ALTER TABLE application_template_versions
  ADD COLUMN promotion_candidate_id TEXT;

ALTER TABLE application_template_versions
  ADD COLUMN policy_version TEXT;

ALTER TABLE application_template_versions
  ADD COLUMN validator_version TEXT;

ALTER TABLE application_template_versions
  ADD COLUMN build_classification TEXT;

ALTER TABLE application_template_versions
  ADD COLUMN external_dependencies_json TEXT NOT NULL DEFAULT '[]';

CREATE INDEX IF NOT EXISTS idx_app_template_versions_catalog_repo
  ON application_template_versions(catalog_repository_id, source_commit_sha)
  WHERE catalog_repository_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_app_template_versions_immutable_update
  BEFORE UPDATE ON application_template_versions
  BEGIN
    SELECT RAISE(ABORT, 'Published application template versions are immutable and cannot be modified');
  END;

CREATE TRIGGER IF NOT EXISTS trg_app_template_versions_immutable_delete
  BEFORE DELETE ON application_template_versions
  WHEN EXISTS (
    SELECT 1 FROM application_templates t
    WHERE t.id = OLD.template_id
  )
  BEGIN
    SELECT RAISE(ABORT, 'Application template versions cannot be deleted while the parent template exists');
  END;

-- 3. Catalog Template Promotion Candidates
CREATE TABLE IF NOT EXISTS catalog_template_promotion_candidates (
  id TEXT PRIMARY KEY,
  catalog_repository_id TEXT NOT NULL REFERENCES catalog_repositories(id) ON DELETE CASCADE,
  repo_full_name TEXT NOT NULL,
  subdir_path TEXT NOT NULL DEFAULT '',
  source_commit_sha TEXT NOT NULL,
  evaluation_run_id TEXT NOT NULL REFERENCES catalog_evaluation_runs(id) ON DELETE CASCADE,
  verification_id TEXT NOT NULL REFERENCES catalog_curator_verifications(id) ON DELETE CASCADE,
  promotion_mode TEXT NOT NULL CHECK (promotion_mode IN ('create_new', 'new_version')),
  target_template_id TEXT REFERENCES application_templates(id) ON DELETE SET NULL,
  parent_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL,
  lifecycle_status TEXT NOT NULL CHECK (
    lifecycle_status IN (
      'candidate_created',
      'validation_pending',
      'validation_failed',
      'ready_for_review',
      'changes_requested',
      'rejected',
      'withdrawn',
      'stale',
      'published'
    )
  ),
  template_name TEXT NOT NULL,
  template_slug TEXT NOT NULL,
  template_description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'api',
  application_type TEXT NOT NULL DEFAULT 'worker-api',
  changelog TEXT NOT NULL DEFAULT '',
  blueprint_json TEXT NOT NULL,
  validation_result_json TEXT NOT NULL DEFAULT '{}',
  build_classification TEXT NOT NULL CHECK (
    build_classification IN (
      'clareos_module_ready',
      'external_build_required',
      'manual_migration_required',
      'unsupported_runtime'
    )
  ),
  compatibility_report_json TEXT NOT NULL DEFAULT '{}',
  source_evidence_json TEXT NOT NULL DEFAULT '{}',
  version_diff_json TEXT,
  policy_version TEXT NOT NULL,
  validator_version TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_by_snapshot_json TEXT NOT NULL DEFAULT '{}',
  reviewed_by TEXT,
  reviewed_by_snapshot_json TEXT,
  review_notes TEXT NOT NULL DEFAULT '',
  public_review_summary TEXT NOT NULL DEFAULT '',
  decision_reason TEXT,
  stale_reason TEXT,
  published_template_id TEXT REFERENCES application_templates(id) ON DELETE SET NULL,
  published_template_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL,
  published_version_number INTEGER,
  published_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_catalog_promo_repo_time
  ON catalog_template_promotion_candidates(catalog_repository_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_catalog_promo_status
  ON catalog_template_promotion_candidates(lifecycle_status, updated_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_promo_active_unique
  ON catalog_template_promotion_candidates(catalog_repository_id, source_commit_sha)
  WHERE lifecycle_status IN ('candidate_created', 'validation_pending', 'validation_failed', 'ready_for_review', 'changes_requested');

CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_promo_published_unique
  ON catalog_template_promotion_candidates(catalog_repository_id, source_commit_sha, verification_id)
  WHERE lifecycle_status = 'published';

-- Database-level promotion eligibility & immutability triggers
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

CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_immutable_delete
  BEFORE DELETE ON catalog_template_promotion_candidates
  WHEN OLD.lifecycle_status = 'published'
    AND EXISTS (
      SELECT 1 FROM catalog_repositories r
      WHERE r.id = OLD.catalog_repository_id
    )
  BEGIN
    SELECT RAISE(ABORT, 'Published promotion provenance records cannot be deleted while the repository exists');
  END;

-- 4. Append-only Promotion Event Audit Trail
CREATE TABLE IF NOT EXISTS catalog_template_promotion_events (
  id TEXT PRIMARY KEY,
  candidate_id TEXT NOT NULL REFERENCES catalog_template_promotion_candidates(id) ON DELETE CASCADE,
  catalog_repository_id TEXT NOT NULL REFERENCES catalog_repositories(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  from_status TEXT,
  to_status TEXT NOT NULL,
  actor_user_id TEXT,
  actor_snapshot_json TEXT NOT NULL DEFAULT '{}',
  summary TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_catalog_promo_events_cand
  ON catalog_template_promotion_events(candidate_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_catalog_promo_events_repo
  ON catalog_template_promotion_events(catalog_repository_id, created_at DESC);

CREATE TRIGGER IF NOT EXISTS trg_catalog_promo_events_immutable_update
  BEFORE UPDATE ON catalog_template_promotion_events
  BEGIN
    SELECT RAISE(ABORT, 'Promotion audit events are immutable and append-only');
  END;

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
