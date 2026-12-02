ALTER TABLE worker_proxy_mappings ADD COLUMN jwt_prev_secret_encrypted TEXT;
ALTER TABLE worker_proxy_mappings ADD COLUMN jwt_prev_secret_iv TEXT;
