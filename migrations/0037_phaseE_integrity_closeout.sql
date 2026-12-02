-- ClareOS Phase E: Guided Application Installation Final Integrity & Security Closeout
-- Adds database-level lifecycle guards, cross-organization relational integrity triggers,
-- terminal completion evidence checks, append-only event protection, and secret org consistency.

-- 1. Enforce organization and template integrity on installation creation (and prevent premature 'installed' INSERT)
CREATE TRIGGER IF NOT EXISTS trg_app_installs_validate_insert
  BEFORE INSERT ON application_installations
  BEGIN
    SELECT CASE
      WHEN NEW.project_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM worker_projects p
        WHERE p.id = NEW.project_id
          AND p.organization_id = NEW.organization_id
      )
      THEN RAISE(ABORT, 'Installation project_id must belong to the same organization')
    END;

    SELECT CASE
      WHEN NEW.cloudflare_account_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM cloudflare_accounts a
        WHERE a.id = NEW.cloudflare_account_id
          AND a.organization_id = NEW.organization_id
      )
      THEN RAISE(ABORT, 'Installation cloudflare_account_id must belong to the same organization')
    END;

    SELECT CASE
      WHEN NEW.template_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM application_templates t
        WHERE t.id = NEW.template_id
          AND t.source_type = NEW.template_source_type
          AND (t.organization_id = NEW.organization_id OR t.organization_id IS NULL)
      )
      THEN RAISE(ABORT, 'Installation template reference is invalid or not accessible to this organization')
    END;

    SELECT CASE
      WHEN NEW.template_version_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM application_template_versions v
        WHERE v.id = NEW.template_version_id
          AND v.template_id = NEW.template_id
          AND v.version_number = NEW.template_version_number
          AND v.checksum_sha256 = NEW.template_checksum_sha256
      )
      THEN RAISE(ABORT, 'Installation template version reference or checksum does not match version record')
    END;

    SELECT CASE
      WHEN NEW.lifecycle_status = 'installed'
      THEN RAISE(ABORT, 'New guided installations cannot be inserted directly in installed state')
    END;
  END;

-- 2. Enforce cross-org integrity, valid lifecycle state transitions, terminal state immutability,
--    and verifiable completion evidence before marking an installation 'installed' (preserving ON DELETE SET NULL cascades).
CREATE TRIGGER IF NOT EXISTS trg_app_installs_lifecycle_guard
  BEFORE UPDATE ON application_installations
  BEGIN
    SELECT CASE
      WHEN NOT (
        -- Parent-deletion ON DELETE SET NULL cascades from SQLite foreign keys
        (
          NEW.project_id IS NULL
          AND OLD.project_id IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM worker_projects p WHERE p.id = OLD.project_id)
          AND NEW.organization_id = OLD.organization_id
          AND NEW.lifecycle_status = OLD.lifecycle_status
        )
        OR (
          NEW.cloudflare_account_id IS NULL
          AND OLD.cloudflare_account_id IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM cloudflare_accounts a WHERE a.id = OLD.cloudflare_account_id)
          AND NEW.organization_id = OLD.organization_id
          AND NEW.lifecycle_status = OLD.lifecycle_status
        )
        OR (
          NEW.template_id IS NULL
          AND OLD.template_id IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM application_templates t WHERE t.id = OLD.template_id)
          AND NEW.organization_id = OLD.organization_id
          AND NEW.lifecycle_status = OLD.lifecycle_status
        )
        OR (
          NEW.template_version_id IS NULL
          AND OLD.template_version_id IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM application_template_versions v WHERE v.id = OLD.template_version_id)
          AND NEW.organization_id = OLD.organization_id
          AND NEW.lifecycle_status = OLD.lifecycle_status
        )
        OR (
          (
            (NEW.confirmed_by IS NULL AND OLD.confirmed_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = OLD.confirmed_by))
            OR (NEW.created_by IS NULL AND OLD.created_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = OLD.created_by))
            OR (NEW.updated_by IS NULL AND OLD.updated_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = OLD.updated_by))
          )
          AND NEW.organization_id = OLD.organization_id
          AND NEW.lifecycle_status = OLD.lifecycle_status
        )
      )
      THEN (
        SELECT CASE
          WHEN NEW.organization_id != OLD.organization_id
          THEN RAISE(ABORT, 'Installation organization_id cannot be reassigned')
          WHEN NEW.project_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM worker_projects p
            WHERE p.id = NEW.project_id AND p.organization_id = NEW.organization_id
          )
          THEN RAISE(ABORT, 'Installation project_id must belong to the same organization')
          WHEN NEW.cloudflare_account_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM cloudflare_accounts a
            WHERE a.id = NEW.cloudflare_account_id AND a.organization_id = NEW.organization_id
          )
          THEN RAISE(ABORT, 'Installation cloudflare_account_id must belong to the same organization')
          WHEN NEW.template_id IS NOT NULL AND (NEW.template_id IS NOT OLD.template_id) AND NOT EXISTS (
            SELECT 1 FROM application_templates t
            WHERE t.id = NEW.template_id
              AND t.source_type = NEW.template_source_type
              AND (t.organization_id = NEW.organization_id OR t.organization_id IS NULL)
          )
          THEN RAISE(ABORT, 'Installation template_id reference is invalid or belongs to another organization')
          WHEN NEW.template_version_id IS NOT NULL AND (NEW.template_version_id IS NOT OLD.template_version_id) AND NOT EXISTS (
            SELECT 1 FROM application_template_versions v
            WHERE v.id = NEW.template_version_id
              AND v.template_id = NEW.template_id
              AND v.version_number = NEW.template_version_number
              AND v.checksum_sha256 = NEW.template_checksum_sha256
          )
          THEN RAISE(ABORT, 'Installation template_version_id reference or checksum is invalid')
          -- Terminal state protections
          WHEN OLD.lifecycle_status = 'installed' AND (
            NEW.lifecycle_status != 'installed'
            OR (NEW.project_id IS NOT OLD.project_id)
            OR (NEW.deployment_id IS NOT OLD.deployment_id)
            OR (NEW.health_check_id IS NOT OLD.health_check_id)
            OR (NEW.completed_at IS NOT OLD.completed_at)
            OR (NEW.cancelled_at IS NOT OLD.cancelled_at)
          )
          THEN RAISE(ABORT, 'Completed installations are terminal and cannot transition backward or alter completion records')
          WHEN OLD.lifecycle_status = 'cancelled' AND (
            NEW.lifecycle_status != 'cancelled'
            OR (NEW.cancelled_at IS NOT OLD.cancelled_at)
          )
          THEN RAISE(ABORT, 'Cancelled installations are terminal and cannot be reopened')
          -- Explicit lifecycle transition graph
          WHEN OLD.lifecycle_status = 'draft' AND NEW.lifecycle_status NOT IN (
            'draft', 'configuring', 'validation_pending', 'ready_for_review', 'awaiting_confirmation',
            'provisioning', 'building', 'failed', 'cancelled'
          )
          THEN RAISE(ABORT, 'Invalid installation lifecycle transition from draft')
          WHEN OLD.lifecycle_status IN ('configuring', 'validation_pending', 'ready_for_review', 'awaiting_confirmation')
            AND NEW.lifecycle_status NOT IN (
              'configuring', 'validation_pending', 'ready_for_review', 'awaiting_confirmation',
              'provisioning', 'building', 'failed', 'cancelled'
            )
          THEN RAISE(ABORT, 'Invalid installation lifecycle transition from pre-execution state')
          WHEN OLD.lifecycle_status = 'provisioning' AND NEW.lifecycle_status NOT IN (
            'provisioning', 'building', 'partially_installed', 'failed', 'cancelled'
          )
          THEN RAISE(ABORT, 'Invalid installation lifecycle transition from provisioning')
          WHEN OLD.lifecycle_status = 'building' AND NEW.lifecycle_status NOT IN (
            'building', 'deploying', 'partially_installed', 'failed', 'cancelled'
          )
          THEN RAISE(ABORT, 'Invalid installation lifecycle transition from building')
          WHEN OLD.lifecycle_status = 'deploying' AND NEW.lifecycle_status NOT IN (
            'deploying', 'verifying', 'installed', 'partially_installed', 'failed', 'cancelled'
          )
          THEN RAISE(ABORT, 'Invalid installation lifecycle transition from deploying')
          WHEN OLD.lifecycle_status = 'verifying' AND NEW.lifecycle_status NOT IN (
            'verifying', 'installed', 'partially_installed', 'failed', 'cancelled'
          )
          THEN RAISE(ABORT, 'Invalid installation lifecycle transition from verifying')
          WHEN OLD.lifecycle_status IN ('partially_installed', 'failed') AND NEW.lifecycle_status NOT IN (
            'configuring', 'validation_pending', 'ready_for_review', 'awaiting_confirmation',
            'provisioning', 'building', 'deploying', 'verifying', 'installed',
            'partially_installed', 'failed', 'cancelled'
          )
          THEN RAISE(ABORT, 'Invalid installation lifecycle transition from recovery state')
          -- Completion evidence check: cannot mark installed without verified deployment & succeeded health check
          WHEN NEW.lifecycle_status = 'installed' AND (
            NEW.project_id IS NULL
            OR NEW.completed_at IS NULL
            OR NEW.deployment_id IS NULL
            OR NEW.health_check_id IS NULL
            OR NOT EXISTS (
              SELECT 1 FROM deployments d
              WHERE d.id = NEW.deployment_id
                AND d.organization_id = NEW.organization_id
                AND d.project_id = NEW.project_id
                AND d.status = 'Success'
            )
            OR NOT EXISTS (
              SELECT 1 FROM application_health_checks hc
              WHERE hc.id = NEW.health_check_id
                AND hc.organization_id = NEW.organization_id
                AND hc.project_id = NEW.project_id
                AND hc.check_status = 'succeeded'
            )
          )
          THEN RAISE(ABORT, 'Cannot mark installation as installed without a successful deployment and succeeded health check')
        END
      )
    END;
  END;

-- 3. Enforce organization consistency on installation staged secrets
CREATE TRIGGER IF NOT EXISTS trg_app_install_secrets_validate_insert
  BEFORE INSERT ON application_installation_secrets
  BEGIN
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM application_installations i
        WHERE i.id = NEW.installation_id
          AND i.organization_id = NEW.organization_id
      )
      THEN RAISE(ABORT, 'Staged secret must reference an installation in the same organization')
    END;
  END;

CREATE TRIGGER IF NOT EXISTS trg_app_install_secrets_validate_update
  BEFORE UPDATE ON application_installation_secrets
  BEGIN
    SELECT CASE
      WHEN NEW.organization_id != OLD.organization_id
        OR NEW.installation_id != OLD.installation_id
        OR NOT EXISTS (
          SELECT 1 FROM application_installations i
          WHERE i.id = NEW.installation_id
            AND i.organization_id = NEW.organization_id
        )
      THEN RAISE(ABORT, 'Staged secret cannot be reassigned to another installation or organization')
    END;
  END;

-- 4. Enforce organization consistency and append-only immutability on application_installation_events
CREATE TRIGGER IF NOT EXISTS trg_app_install_events_validate_insert
  BEFORE INSERT ON application_installation_events
  BEGIN
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM application_installations i
        WHERE i.id = NEW.installation_id
          AND i.organization_id = NEW.organization_id
      )
      THEN RAISE(ABORT, 'Installation event must reference an installation in the same organization')
    END;
  END;

CREATE TRIGGER IF NOT EXISTS trg_app_install_events_immutable_update
  BEFORE UPDATE ON application_installation_events
  WHEN NOT (
    NEW.actor_user_id IS NULL
    AND OLD.actor_user_id IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = OLD.actor_user_id)
    AND NEW.id = OLD.id
    AND NEW.organization_id = OLD.organization_id
    AND NEW.installation_id = OLD.installation_id
    AND NEW.event_type = OLD.event_type
    AND (NEW.from_status IS OLD.from_status)
    AND (NEW.to_status IS OLD.to_status)
    AND (NEW.step_number IS OLD.step_number)
    AND NEW.status = OLD.status
    AND NEW.summary = OLD.summary
    AND NEW.details_json = OLD.details_json
    AND NEW.created_at = OLD.created_at
  )
  BEGIN
    SELECT RAISE(ABORT, 'Installation lifecycle events are append-only and cannot be modified');
  END;

CREATE TRIGGER IF NOT EXISTS trg_app_install_events_immutable_delete
  BEFORE DELETE ON application_installation_events
  WHEN EXISTS (
    SELECT 1 FROM application_installations i
    WHERE i.id = OLD.installation_id
  ) AND EXISTS (
    SELECT 1 FROM organizations o
    WHERE o.id = OLD.organization_id
  )
  BEGIN
    SELECT RAISE(ABORT, 'Installation lifecycle events cannot be deleted while the installation exists');
  END;
