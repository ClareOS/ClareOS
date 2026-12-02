-- Persist requested user verification policy per WebAuthn challenge for registration verification
ALTER TABLE webauthn_challenges ADD COLUMN user_verification TEXT NOT NULL DEFAULT 'preferred';
