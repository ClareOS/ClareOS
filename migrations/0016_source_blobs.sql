-- Migration 0016: Durable D1 Source Blob Fallback Storage
-- Ensures _wm_source_blobs exists via explicit D1 migrations so deployments
-- running with DISABLE_RUNTIME_MIGRATIONS="true" do not rely on runtime DDL
-- when SOURCE_BUCKET (R2) is omitted.

CREATE TABLE IF NOT EXISTS _wm_source_blobs (
  key TEXT PRIMARY KEY,
  body TEXT NOT NULL,
  encoding TEXT NOT NULL DEFAULT 'utf8',
  content_type TEXT,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_wm_source_blobs_updated ON _wm_source_blobs(updated_at);
