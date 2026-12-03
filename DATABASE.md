# Database Schema (Cloudflare D1)

Migrations are located in `migrations/` (`0001_initial.sql` through `0037_phaseE_integrity_closeout.sql`). All tables enforce UUID primary keys, foreign key constraints (`ON DELETE CASCADE` where appropriate), timestamps, indexes, and strict `organization_id` tenant isolation.

## Tables

1. `users` — Registered platform users with Argon2id password hashes (`$argon2id$...`) and MFA-ready fields.
2. `organizations` — Multi-tenant organizations with scheduled sync interval preferences.
3. `organization_members` — Membership join table enforcing `super_admin`, `org_admin`, `developer`, and `viewer` roles.
4. `sessions` — SHA-256 hashed session tokens, bound CSRF tokens, expiration, and revocation timestamps.
5. `password_resets` — Time-limited SHA-256 hashed password reset tokens.
6. `cloudflare_accounts` — Connected Cloudflare accounts storing AES-256-GCM encrypted API tokens, OAuth access tokens, OAuth refresh tokens, initialization vectors, `key_version`, `token_expires_at`, scopes, and sync metadata.
7. `oauth_states` — Short-lived OAuth CSRF state hashes and encrypted PKCE `code_verifier` values (single-use `consumed_at`).
8. `worker_projects` — Managed Worker projects (`main_module`, compatibility date/flags, observability).
9. `project_files` — Individual JS/TS/JSON/WASM/asset modules synced to R2.
10. `project_revisions` — Immutable R2 snapshot manifests (`r2_snapshot_key`, SHA-256 checksum).
11. `worker_configurations` — Environment and per-account compatibility/routing overrides.
12. `worker_bindings` — Plaintext vars, encrypted `secret_text` bindings (`encrypted_value`, `value_iv`), and KV/R2/D1/DO/Service/Queue bindings with approval tracking.
13. `account_worker_inventory` — Synchronized live Worker state per connected account (`etag`, `latest_version_id`, `is_deleted_remote`, `external_change_detected`, `managed_project_id`).
14. `deployment_batches` — Bulk deployment batch summary (`total_jobs`, `succeeded_jobs`, `failed_jobs`, `cancelled_jobs`, rollback metadata).
15. `deployments` — Individual per-account deployment jobs with idempotency keys, attempt counters, Cloudflare version/deployment IDs, and structured log arrays.
16. `deployment_attempts` — Per-retry attempt telemetry (`http_status`, `cf_ray_id`, `duration_ms`, `error_message`).
17. `deployment_versions` — Active and historical deployed version pointers linked to R2 snapshots for rollback.
18. `audit_logs` — Immutable organization security & operational audit trail.
19. `notifications` — Organization/operator alerts.
20. `worker_proxy_routes` — Tracked Cloudflare Zone Worker Routes managed in Primary Accounts (`zone_id`, `cf_route_id`, `pattern`, `script_name`, `status`).
21. `worker_proxy_mappings` — Hostname-to-Worker proxy registry linking Primary Account/Zone/Route to Secondary Account Worker `workers.dev` upstream URLs, health status, latency, and header forwarding policies.
22. `worker_proxy_logs` — Sanitized metadata-only proxy request logs (`correlation_id`, `public_hostname`, `http_method`, `request_path`, `upstream_hostname`, `response_status`, `latency_ms`, `error_category`); never stores Authorization headers, cookies, bodies, or credentials.

## Applying Migrations

```bash
# Local D1 via pinned Wrangler
bunx --no-install wrangler d1 migrations apply clareos-db --local

# Remote Production D1 (applied automatically by `npm run deploy`)
bunx --no-install wrangler d1 migrations apply clareos-db --remote
```
