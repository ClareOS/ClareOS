-- Migration 0008: Retention & cleanup indexes for transient auth/security tables
-- Supports bounded, index-backed cleanup without table-wide lock scans.

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires
  ON webauthn_challenges(expires_at, consumed_at);

CREATE INDEX IF NOT EXISTS idx_email_verifications_expires
  ON email_verifications(expires_at, verified_at);

CREATE INDEX IF NOT EXISTS idx_password_resets_expires
  ON password_resets(expires_at, used_at);

CREATE INDEX IF NOT EXISTS idx_login_history_created
  ON login_history(created_at);

CREATE INDEX IF NOT EXISTS idx_sessions_expires
  ON sessions(expires_at, revoked_at);

CREATE INDEX IF NOT EXISTS idx_oauth_states_expires
  ON oauth_states(expires_at, consumed_at);

CREATE INDEX IF NOT EXISTS idx_user_oauth_states_expires
  ON user_oauth_states(expires_at, consumed_at);
