-- FlareOS Phase 2 Migration: Identity, Sessions, MFA, WebAuthn, Social SSO, Granular RBAC & Account Metadata

-- Extend organization_members to support 'operator' role and granular custom permissions
CREATE TABLE _mig0005_expected (expected_count INTEGER NOT NULL);
INSERT INTO _mig0005_expected (expected_count)
SELECT COUNT(*) FROM organization_members;

CREATE TABLE organization_members_new (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('super_admin', 'org_admin', 'developer', 'operator', 'viewer')),
  custom_permissions_json TEXT NOT NULL DEFAULT '{}',
  invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, user_id)
);

INSERT INTO organization_members_new (id, organization_id, user_id, role, custom_permissions_json, invited_by, created_at, updated_at)
SELECT id, organization_id, user_id, role, '{}', invited_by, created_at, updated_at FROM organization_members;

CREATE TABLE _mig0005_verify (
  check_name TEXT NOT NULL,
  expected_count INTEGER NOT NULL,
  actual_count INTEGER NOT NULL,
  CHECK (actual_count = expected_count)
);

INSERT INTO _mig0005_verify (check_name, expected_count, actual_count)
SELECT 'pre_drop_copy', (SELECT expected_count FROM _mig0005_expected), (SELECT COUNT(*) FROM organization_members_new);

DROP TABLE organization_members;
ALTER TABLE organization_members_new RENAME TO organization_members;
CREATE INDEX IF NOT EXISTS idx_org_members_org ON organization_members(organization_id);
CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id);

INSERT INTO _mig0005_verify (check_name, expected_count, actual_count)
SELECT 'post_rename_members', (SELECT expected_count FROM _mig0005_expected), (SELECT COUNT(*) FROM organization_members);

DROP TABLE _mig0005_verify;
DROP TABLE _mig0005_expected;

-- Extend users for lockout & verification tracking
ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until TEXT;
ALTER TABLE users ADD COLUMN email_verified_at TEXT;
ALTER TABLE users ADD COLUMN password_updated_at TEXT;

-- Extend sessions for idle timeout, MFA step-up tracking, and device management
ALTER TABLE sessions ADD COLUMN last_active_at TEXT;
ALTER TABLE sessions ADD COLUMN idle_expires_at TEXT;
ALTER TABLE sessions ADD COLUMN mfa_verified INTEGER NOT NULL DEFAULT 1;
ALTER TABLE sessions ADD COLUMN device_label TEXT;
ALTER TABLE sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password';

-- Extend cloudflare_accounts for Multi-Account Center metadata
ALTER TABLE cloudflare_accounts ADD COLUMN alias TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN labels_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_accounts ADD COLUMN account_group TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN is_default INTEGER NOT NULL DEFAULT 0;

-- Email Verification Tokens
CREATE TABLE IF NOT EXISTS email_verifications (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  verified_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_verifications_hash ON email_verifications(token_hash);

-- TOTP Recovery Codes (hashed)
CREATE TABLE IF NOT EXISTS totp_recovery_codes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_totp_recovery_user ON totp_recovery_codes(user_id);

-- WebAuthn / Passkey Credentials
CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key_spki TEXT NOT NULL,
  algorithm INTEGER NOT NULL DEFAULT -7,
  transports_json TEXT NOT NULL DEFAULT '[]',
  device_name TEXT NOT NULL DEFAULT 'Passkey',
  sign_count INTEGER NOT NULL DEFAULT 0,
  last_used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials(user_id);

-- WebAuthn Ephemeral Challenges
CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  email TEXT,
  challenge TEXT NOT NULL UNIQUE,
  flow_type TEXT NOT NULL CHECK (flow_type IN ('registration', 'authentication')),
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_val ON webauthn_challenges(challenge);

-- Identity Domain A: User Social Login Identities (strictly isolated from Cloudflare & GitHub repo integrations)
CREATE TABLE IF NOT EXISTS user_oauth_accounts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('google', 'github', 'microsoft')),
  provider_user_id TEXT NOT NULL,
  email TEXT NOT NULL,
  display_name TEXT,
  avatar_url TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(provider, provider_user_id)
);
CREATE INDEX IF NOT EXISTS idx_user_oauth_user ON user_oauth_accounts(user_id);

-- User SSO OAuth States
CREATE TABLE IF NOT EXISTS user_oauth_states (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL CHECK (provider IN ('google', 'github', 'microsoft')),
  mode TEXT NOT NULL CHECK (mode IN ('login', 'link')),
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  state_hash TEXT NOT NULL UNIQUE,
  code_verifier_encrypted TEXT NOT NULL,
  code_verifier_iv TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_oauth_states_hash ON user_oauth_states(state_hash);

-- Login & Suspicious Sign-In History
CREATE TABLE IF NOT EXISTS login_history (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL,
  email TEXT NOT NULL,
  method TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('success', 'failure', 'mfa_pending', 'locked')),
  failure_reason TEXT,
  ip_address TEXT,
  user_agent TEXT,
  is_suspicious INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_history_user ON login_history(user_id, created_at DESC);

-- Organization Invitations (token-based)
CREATE TABLE IF NOT EXISTS organization_invitations (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('super_admin', 'org_admin', 'developer', 'operator', 'viewer')),
  custom_permissions_json TEXT NOT NULL DEFAULT '{}',
  token_hash TEXT NOT NULL UNIQUE,
  invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  expires_at TEXT NOT NULL,
  accepted_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_org_invitations_org ON organization_invitations(organization_id, created_at DESC);
