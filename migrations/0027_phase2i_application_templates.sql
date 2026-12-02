-- Phase 2I: Reusable Application Templates & Deployment Blueprints
-- Strictly additive migration preserving all existing projects, bindings, deployments, and previews.

CREATE TABLE IF NOT EXISTS application_templates (
  id TEXT PRIMARY KEY,
  organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
  source_type TEXT NOT NULL CHECK (source_type IN ('builtin', 'organization')),
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'api',
  application_type TEXT NOT NULL DEFAULT 'worker-api',
  status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('draft', 'published', 'archived')),
  source_project_id TEXT REFERENCES worker_projects(id) ON DELETE SET NULL,
  latest_version_number INTEGER NOT NULL DEFAULT 1,
  latest_version_id TEXT,
  preview_compatible INTEGER NOT NULL DEFAULT 1,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  archived_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_builtin_slug
  ON application_templates(slug)
  WHERE source_type = 'builtin';

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_templates_org_slug
  ON application_templates(organization_id, slug)
  WHERE organization_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_app_templates_org_status
  ON application_templates(organization_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS application_template_versions (
  id TEXT PRIMARY KEY,
  template_id TEXT NOT NULL REFERENCES application_templates(id) ON DELETE CASCADE,
  organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
  version_number INTEGER NOT NULL,
  changelog TEXT NOT NULL DEFAULT '',
  compatibility_requirements_json TEXT NOT NULL DEFAULT '{}',
  blueprint_json TEXT NOT NULL,
  validation_json TEXT NOT NULL DEFAULT '{}',
  checksum_sha256 TEXT NOT NULL,
  is_published INTEGER NOT NULL DEFAULT 1,
  published_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  published_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(template_id, version_number)
);

CREATE INDEX IF NOT EXISTS idx_app_template_versions_tmpl
  ON application_template_versions(template_id, version_number DESC);

CREATE TABLE IF NOT EXISTS application_template_update_proposals (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES worker_projects(id) ON DELETE CASCADE,
  template_id TEXT NOT NULL REFERENCES application_templates(id) ON DELETE CASCADE,
  from_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL,
  to_version_id TEXT NOT NULL REFERENCES application_template_versions(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applied', 'rejected', 'conflict')),
  diff_json TEXT NOT NULL DEFAULT '{}',
  conflicts_json TEXT NOT NULL DEFAULT '[]',
  resolution_choices_json TEXT NOT NULL DEFAULT '{}',
  confirmation_digest TEXT NOT NULL,
  applied_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  applied_at TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_app_tmpl_updates_proj
  ON application_template_update_proposals(organization_id, project_id, created_at DESC);

ALTER TABLE worker_projects
  ADD COLUMN template_id TEXT REFERENCES application_templates(id) ON DELETE SET NULL;

ALTER TABLE worker_projects
  ADD COLUMN template_version_id TEXT REFERENCES application_template_versions(id) ON DELETE SET NULL;

ALTER TABLE worker_projects
  ADD COLUMN template_version_number INTEGER;

ALTER TABLE worker_projects
  ADD COLUMN template_applied_at TEXT;

ALTER TABLE worker_projects
  ADD COLUMN template_parameters_json TEXT NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS idx_worker_projects_template
  ON worker_projects(organization_id, template_id);
