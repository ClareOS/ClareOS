-- Phase 2G: Agency & Multi-Client Workspace
-- Strictly additive migration preserving all existing organizations, memberships, and sessions.

CREATE TABLE IF NOT EXISTS agency_profiles (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
  agency_name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  contact_email TEXT,
  description TEXT NOT NULL DEFAULT '',
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agency_profiles_org ON agency_profiles(organization_id);
CREATE INDEX IF NOT EXISTS idx_agency_profiles_slug ON agency_profiles(slug);

CREATE TABLE IF NOT EXISTS agency_client_relationships (
  id TEXT PRIMARY KEY,
  agency_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  client_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
  access_preset TEXT NOT NULL DEFAULT 'overview_only',
  granted_levels_json TEXT NOT NULL DEFAULT '["overview"]',
  granted_permissions_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  approved_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  approved_at TEXT,
  suspended_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  suspended_at TEXT,
  suspension_reason TEXT,
  revoked_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  revoked_at TEXT,
  revocation_reason TEXT,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(agency_organization_id, client_organization_id),
  CHECK (agency_organization_id != client_organization_id)
);

CREATE INDEX IF NOT EXISTS idx_agency_rels_agency ON agency_client_relationships(agency_organization_id, status);
CREATE INDEX IF NOT EXISTS idx_agency_rels_client ON agency_client_relationships(client_organization_id, status);

CREATE TABLE IF NOT EXISTS agency_client_invitations (
  id TEXT PRIMARY KEY,
  agency_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  target_client_organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
  target_client_identifier TEXT NOT NULL,
  target_client_email TEXT,
  initiated_by_side TEXT NOT NULL CHECK (initiated_by_side IN ('agency', 'client')),
  requested_levels_json TEXT NOT NULL DEFAULT '["overview"]',
  token_hash TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected', 'revoked', 'expired')),
  expires_at TEXT NOT NULL,
  accepted_at TEXT,
  accepted_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  rejected_at TEXT,
  rejected_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  revoked_at TEXT,
  revoked_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  notification_status_json TEXT NOT NULL DEFAULT '{}',
  invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  message TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agency_inv_agency ON agency_client_invitations(agency_organization_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agency_inv_client ON agency_client_invitations(target_client_organization_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agency_inv_token ON agency_client_invitations(token_hash);

CREATE TABLE IF NOT EXISTS agency_client_assignments (
  id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES agency_client_relationships(id) ON DELETE CASCADE,
  agency_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  client_organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  agency_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  max_levels_json TEXT NOT NULL DEFAULT '["overview","monitoring","deployments","domains","infrastructure","admin"]',
  assigned_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  revoked_at TEXT,
  UNIQUE(relationship_id, agency_user_id)
);

CREATE INDEX IF NOT EXISTS idx_agency_assign_user ON agency_client_assignments(agency_organization_id, agency_user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_agency_assign_rel ON agency_client_assignments(relationship_id, revoked_at);

ALTER TABLE sessions ADD COLUMN active_client_relationship_id TEXT;
ALTER TABLE sessions ADD COLUMN active_client_organization_id TEXT;
