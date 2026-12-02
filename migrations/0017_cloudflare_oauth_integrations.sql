-- Migration 0017: Cloudflare OAuth 2.0 + PKCE Account Integrations & Explicit Consent Isolation

ALTER TABLE oauth_states ADD COLUMN flow_source TEXT NOT NULL DEFAULT 'accounts';
ALTER TABLE oauth_states ADD COLUMN requested_features_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE oauth_states ADD COLUMN select_accounts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE oauth_states ADD COLUMN response_mode TEXT NOT NULL DEFAULT 'popup';
ALTER TABLE oauth_states ADD COLUMN target_connection_id TEXT;

ALTER TABLE cloudflare_accounts ADD COLUMN oauth_connection_id TEXT;
ALTER TABLE cloudflare_accounts ADD COLUMN authorized_features_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS cloudflare_oauth_connections (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL DEFAULT 'cloudflare',
  auth_method TEXT NOT NULL DEFAULT 'pkce_public',
  status TEXT NOT NULL CHECK (status IN ('connected', 'expired', 'revoked', 'disconnected', 'error')) DEFAULT 'connected',
  status_message TEXT,
  subject_id TEXT,
  subject_email TEXT,
  subject_name TEXT,
  requested_scopes_json TEXT NOT NULL DEFAULT '[]',
  granted_scopes_json TEXT NOT NULL DEFAULT '[]',
  requested_features_json TEXT NOT NULL DEFAULT '[]',
  authorized_account_ids_json TEXT NOT NULL DEFAULT '[]',
  authorized_accounts_json TEXT NOT NULL DEFAULT '[]',
  encrypted_access_token TEXT,
  access_token_iv TEXT,
  encrypted_refresh_token TEXT,
  refresh_token_iv TEXT,
  key_version TEXT NOT NULL DEFAULT 'v1',
  token_expires_at TEXT,
  redirect_uri TEXT,
  connected_at TEXT NOT NULL,
  last_synced_at TEXT,
  last_refreshed_at TEXT,
  revoked_at TEXT,
  disconnected_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_user_org ON cloudflare_oauth_connections(user_id, organization_id, status);
CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_org ON cloudflare_oauth_connections(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cf_accounts_oauth_conn ON cloudflare_accounts(oauth_connection_id);
