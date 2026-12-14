# Phase 1F-B.0 — Migration 0039 Architecture Design Audit

> **Document Classification:** STRICTLY DESIGN ONLY — **NOT EXECUTED / NOT IMPLEMENTED**  
> **Scope & Repository Boundary:** ClareOS Main Application Repository (`migrations/0001`–`0038`, `src/worker/*`, `src/integrations/cloudflare/oauth/*`, `scripts/migrate-d1.ts`, `wrangler.toml`)  
> **Compatibility Baseline:** Completed Phase 1F-A (1F-A.2 through 1F-A.9)  
> **Mutation Guard:** Zero source files, SQL migrations (`0039_*.sql` was **not** created), `d1-bootstrap.ts`, `wrangler.toml`, CI/CD workflows, secrets, environment variables, or persistent D1 databases were modified.

---

## Epistemic Labeling Legend

To maintain strict auditability across all 17 sections, findings and proposals are categorized using explicit tags:

- **[VERIFIED FACT]:** Directly observed in repository files, line numbers, SQL schemas, or in-memory read-only SQLite validation.
- **[DESIGN RECOMMENDATION]:** Proposed schema, lock protocol, or Phase 1F-B runtime architecture.
- **[ASSUMPTION]:** Explicit operational/platform premise that implementation must validate or monitor.
- **[UNRESOLVED QUESTION]:** Product or architectural choice requiring explicit confirmation in Section 16 before Phase 1F-B implementation begins.

---

## 1. Executive Summary

### 1.1 Architectural Verdict

- **[VERIFIED FACT]:** Phase 1F-A (1F-A.2 through 1F-A.9) established fail-closed OAuth scope validation (`src/integrations/cloudflare/oauth/scope-response.ts`), token preservation on fail-closed refresh (`src/worker/services/credentials.ts`, `src/worker/routes/cloudflare-integrations.ts`, `src/worker/routes/accounts.ts`), additive-upgrade downgrade protection, status-gated DTO sanitization, stale `oauth_connection_id` remediation on credential switches, and explicit `CLOUDFLARE_OAUTH_REDIRECT_URI` precedence on top of the existing `0001`–`0038` D1 schema.
- **[VERIFIED FACT]:** Four structural limitations remain in the current `0001`–`0038` schema and runtime that cannot be resolved safely without **Migration 0039**:
  1. **Single-Connection Overwrite on `cloudflare_accounts`:** `cloudflare_accounts` enforces `UNIQUE(organization_id, cf_account_id)` (`migrations/0001_initial.sql:103`) and carries a single nullable `oauth_connection_id TEXT` column (`migrations/0017_cloudflare_oauth_integrations.sql:9`). In `handleIntegrationCallback()` (`src/worker/routes/cloudflare-integrations.ts:1676-1687, 2159, 2187`), connecting a second OAuth grant for the same `subject_id` silently overwrites the first connection row, and updating `cloudflare_accounts.oauth_connection_id = connectionId` clobbers any prior connection's account linkage, causing `GET /api/integrations/cloudflare/accounts` (`:2383-2391`) to hide accounts linked to sibling connections.
  2. **Missing Connection-Level Provenance & Discrepancy Columns:** `cloudflare_oauth_connections` (`migrations/0017_cloudflare_oauth_integrations.sql:12-42`) lacks `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, and `granted_features_json`. `sanitizeConnectionForClient()` (`src/worker/routes/cloudflare-integrations.ts:481-578`) depends on `fetchLinkedAccountScopeMetaMap()` (`:370-479`) querying `cloudflare_accounts WHERE oauth_connection_id IN (...)`, degrading connection DTO accuracy whenever an account is detached or switched.
  3. **Cross-Isolate Token Refresh Race & Missing Connection Lock Columns:** `cloudflare_accounts.refresh_lock_id` and `refresh_lock_until` (`migrations/0015_broker_hardening.sql:18-19`) have **zero readers or writers** in `src/`. Token refresh deduping relies solely on an isolate-local `Map` (`inFlightTokenRefreshes` in `src/worker/services/credentials.ts:70`), while `POST /api/integrations/cloudflare/refresh` (`src/worker/routes/cloudflare-integrations.ts:2548-2906`) and `POST /api/accounts/:id/quick-connect` (`src/worker/routes/accounts.ts:2739-3115`) perform no locking at all. Meanwhile `cloudflare_oauth_connections` lacks any lock columns. Concurrent isolate refreshes can race to spend single-use Cloudflare refresh tokens.
  4. **Missing DB-Level Tenant Isolation Constraints on OAuth Linkages & Encryption/Cleanup Coverage Gaps:** `cloudflare_accounts.oauth_connection_id` has no FK or same-org trigger. Additionally, `src/worker/services/encryption-rotation.ts:130-535` **omits** `cloudflare_oauth_connections`, `cloudflare_oauth_pending`, `broker_oauth_states`, `broker_oauth_pending`, `broker_installations` (and five other encrypted tables), and `src/worker/services/auth-cleanup.ts:87-226` **omits** `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`.

### 1.2 Summary of Proposed Design

- **[DESIGN RECOMMENDATION]:** Keep `cloudflare_accounts` (`id`, `UNIQUE(organization_id, cf_account_id)`) untouched as the canonical organization-scoped Cloudflare account anchor so **all 24 downstream foreign keys across 21 tables** require zero modification and zero table rebuilds.
- **[DESIGN RECOMMENDATION]:** Add `cloudflare_oauth_connection_accounts` as an N:M junction table enforced by composite tenant-isolated foreign keys (`(organization_id, connection_id)` and `(organization_id, cloudflare_account_id)`) and validation/cleanup triggers, alongside first-class provenance/discrepancy/lock columns on connections, accounts, junction links, and pending records.
- **[DESIGN RECOMMENDATION]:** Deploy an atomic D1 Compare-And-Swap (CAS) distributed refresh lease modeled on `src/worker/services/broker-installation.ts:694-820`, hardened against D1 `batch()` zero-row update semantics using `EXISTS` fencing predicates.

---

## 2. Current Database Architecture

Every item in this section is a **[VERIFIED FACT]** from direct inspection of `migrations/0001`–`0038`, `src/worker/d1-bootstrap.ts`, `scripts/migrate-d1.ts`, `wrangler.toml`, and `src/runtime/d1-sqlite.ts`.

### 2.1 Migration Inventory & D1 Execution Model

| Component | Verified Current State | Source Citation |
| :--- | :--- | :--- |
| Migration count & parity | Exactly **38 SQL migrations** (`0001_initial.sql` through `0038_cloudflare_oauth_permissions.sql`) registered 1:1 in `REQUIRED_MIGRATIONS`. | `migrations/`, `src/worker/d1-bootstrap.ts:4-43` |
| Static safety gate | `inspectMigrationSqlSafety()` rejects `TRUNCATE TABLE`, `ALTER TABLE ... DROP COLUMN`, `PRAGMA foreign_keys = OFF\|0\|false`, `CREATE TABLE IF NOT EXISTS *_new\|*_mig*`, `INSERT OR IGNORE INTO *_new`, and unsafe `DROP TABLE`. | `scripts/migrate-d1.ts:12-87` |
| Manifest parity check | `npm run migrations:check` verifies 1:1 match between disk `.sql` files and `REQUIRED_MIGRATIONS`; any new `0039` file must also be implemented inside `performBootstrap()` in `d1-bootstrap.ts`. | `scripts/migrate-d1.ts:134-155`, `src/worker/d1-bootstrap.ts:4412-4505` |
| Production runtime gate | `wrangler.toml` sets `DISABLE_RUNTIME_MIGRATIONS = "true"` across production, `staging`, and `preview`; schema changes must be applied via D1 migrations before Worker traffic. | `wrangler.toml:48-112` |
| Local & Cloudflare D1 `batch()` behavior | `LocalD1Database.batch()` wraps statements inside `BEGIN IMMEDIATE ... COMMIT` (`ROLLBACK` on SQL exception). However, an `UPDATE ... WHERE <predicate>` matching **0 rows** does **not** raise a SQL error and does **not** abort subsequent statements in the same `batch()`. | `src/runtime/d1-sqlite.ts:192-215` |

### 2.2 `cloudflare_accounts` Current Schema (`0001`, `0013`, `0014`, `0015`, `0017`)

- **Core identity & auth (`migrations/0001_initial.sql:75-107`):**
  - `id TEXT PRIMARY KEY`
  - `organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE`
  - `cf_account_id TEXT NOT NULL`, `UNIQUE(organization_id, cf_account_id)` (`:103`)
  - `auth_type TEXT NOT NULL CHECK (auth_type IN ('api_token', 'oauth'))`
  - `status TEXT NOT NULL CHECK (status IN ('connected', 'disconnected', 'error', 'expired', 'pending')) DEFAULT 'pending'`
  - Encrypted fields: `encrypted_api_token`/`api_token_iv`, `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv`, `key_version TEXT NOT NULL DEFAULT 'v1'`
  - `created_by TEXT REFERENCES users(id) ON DELETE SET NULL` (nullable when creator user is removed)
- **Platform integration additions (`migrations/0013_platform_integrations.sql:24-28`):**
  - `oauth_redirect_uri`, `granted_scopes_json`, `permission_probe_json`, `last_permission_check_at`, `selected_accounts_json`
- **Broker & provenance additions (`migrations/0014_central_broker_integration.sql:92-102`):**
  - `connection_origin TEXT NOT NULL DEFAULT 'direct'`, `broker_installation_id`, `cloudflare_sub`, `requested_scopes_json`, `missing_scopes_json`, `requested_capabilities_json`, `granted_capabilities_json`, `scope_grant_status`, `upstream_revocation_status`, `upstream_revoked_at`, `upstream_revocation_error`
- **Hardening additions (`migrations/0015_broker_hardening.sql:18-19`):**
  - `refresh_lock_id TEXT`, `refresh_lock_until TEXT` — **verified unused across all files in `src/`**
- **Integration pointer additions (`migrations/0017_cloudflare_oauth_integrations.sql:9-10, 46`):**
  - `oauth_connection_id TEXT` (nullable, **no `REFERENCES`**, **no `ON DELETE SET NULL`**, indexed by `idx_cf_accounts_oauth_conn`)
  - `authorized_features_json TEXT NOT NULL DEFAULT '[]'`
- **Gaps on `cloudflare_accounts`:** Missing explicit `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, and an `(organization_id, id)` unique index for composite FKs.

### 2.3 `cloudflare_oauth_connections`, `oauth_states`, `cloudflare_oauth_pending`, & `0038` Tables

- **`cloudflare_oauth_connections` (`migrations/0017_cloudflare_oauth_integrations.sql:12-45`):**
  - `id TEXT PRIMARY KEY`, `organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE`, `user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE` (**NOT NULL** unlike `cloudflare_accounts.created_by`).
  - `status TEXT NOT NULL CHECK (status IN ('connected', 'expired', 'revoked', 'disconnected', 'error')) DEFAULT 'connected'`
  - Token/scope fields: `subject_id`, `subject_email`, `subject_name`, `requested_scopes_json`, `granted_scopes_json`, `requested_features_json`, `authorized_account_ids_json`, `authorized_accounts_json`, `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv`, `key_version`, `token_expires_at`, `redirect_uri`, lifecycle timestamps.
  - **Missing columns:** `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `granted_features_json`, `refresh_lock_id`, `refresh_lock_until`, `connection_label`.
- **`oauth_states` (`migrations/0001_initial.sql:109-123` + `0017:3-7`):**
  - `flow_source` (`'accounts'` | `'integrations'`), `requested_features_json`, `select_accounts`, `response_mode`, `target_connection_id TEXT` (polymorphic!).
  - Missing `(expires_at, consumed_at)` index note: `0008_auth_retention_indexes.sql` already exists (not relied upon for `target_connection_id`), and `target_connection_id` has no index or typed companion `target_account_id`.
- **`cloudflare_oauth_pending` (`migrations/0013_platform_integrations.sql:30-49`):**
  - Stores `encrypted_access_token`/`iv`, `encrypted_refresh_token`/`iv`, `key_version`, `scopes` (space-delimited string), `accounts_json` (overloaded by `accounts.ts:1815-1830` to pack `{ accounts, scopeMetadata }`), `expires_at`, `consumed_at`.
  - Only indexed by `idx_cf_oauth_pending_org(organization_id, expires_at)`; lacks `(expires_at, consumed_at)` cleanup index and typed scope/target columns.
- **Permission Profiles & Configs (`migrations/0038_cloudflare_oauth_permissions.sql:5-44`):**
  - `cloudflare_oauth_permission_profiles` (`UNIQUE(organization_id, slug)`) and `cloudflare_oauth_permission_configs` (`UNIQUE(organization_id, user_id)`) manage *desired* authorize-time scopes. These remain compatible without schema changes.

---

## 3. Existing Constraints and Foreign-Key Dependency Map

**[VERIFIED FACT]:** Exhaustive inspection (`grep -rn "REFERENCES cloudflare_accounts" migrations/`) confirms **24 column-level foreign keys across 21 tables** pointing to `cloudflare_accounts(id)`, plus cross-organization triggers in `0037_phaseE_integrity_closeout.sql`.

| Migration & Line | Dependent Table | FK Column | On Delete Behavior | Cross-Org Trigger / Additional Constraint |
| :--- | :--- | :--- | :--- | :--- |
| `0001_initial.sql:185` | `worker_configurations` | `cloudflare_account_id` | `ON DELETE CASCADE` | Nullable |
| `0001_initial.sql:202` | `worker_bindings` | `cloudflare_account_id` | `ON DELETE CASCADE` | Nullable |
| `0001_initial.sql:222` | `account_worker_inventory` | `cloudflare_account_id` | `ON DELETE CASCADE` | `UNIQUE(cloudflare_account_id, script_name)` |
| `0001_initial.sql:275` | `deployments` | `cloudflare_account_id` | `ON DELETE CASCADE` | Indexed (`idx_deployments_account`) |
| `0001_initial.sql:324` | `deployment_versions` | `cloudflare_account_id` | `ON DELETE CASCADE` | Indexed (`idx_deploy_versions_account`) |
| `0002_worker_proxy.sql:18` | `worker_proxy_routes` | `primary_cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0002_worker_proxy.sql:37` | `worker_proxy_mappings` | `primary_cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0002_worker_proxy.sql:45` | `worker_proxy_mappings` | `secondary_cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0004_platform_extensions.sql:58` | `worker_canary_rollouts` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0004_platform_extensions.sql:117` | `worker_tail_sessions` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0013_platform_integrations.sql:54` | `cloudflare_resources` | `cloudflare_account_id` | `ON DELETE CASCADE` | `UNIQUE(organization_id, cloudflare_account_id, resource_type, resource_id)` |
| `0013_platform_integrations.sql:91` | `deployment_provisioning_runs` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0014_central_broker_integration.sql:46` | `broker_oauth_states` | `target_account_id` | `ON DELETE SET NULL` | Nullable |
| `0014_central_broker_integration.sql:68` | `broker_oauth_pending` | `target_account_id` | `ON DELETE SET NULL` | Nullable |
| `0019_phase2a_domain_management.sql:6` | `domain_profiles` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0019_phase2a_domain_management.sql:30` | `domain_mappings` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0019_phase2a_domain_management.sql:37` | `domain_mappings` | `target_account_id` | `ON DELETE SET NULL` | Nullable |
| `0020_phase2b_security_center.sql:26` | `cloudflare_access_app_states` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0021_phase2c_ai_and_gateway.sql:6` | `ai_provider_credentials` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0021_phase2c_ai_and_gateway.sql:33` | `ai_gateway_profiles` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0021_phase2c_ai_and_gateway.sql:55` | `ai_proposed_changes` | `cloudflare_account_id` | `ON DELETE SET NULL` | Nullable |
| `0026_phase2h_preview_environments.sql:12` | `preview_environments` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0026_phase2h_preview_environments.sql:115` | `preview_environment_resources` | `cloudflare_account_id` | `ON DELETE CASCADE` | `NOT NULL` |
| `0036_phaseE_guided_installations.sql:18` | `application_installations` | `cloudflare_account_id` | `ON DELETE SET NULL` | **`0037` triggers (`:18-25`, `:70-75`, `:109-113`) enforce same-org match & handle `ON DELETE SET NULL`** |

**Foreign-Key Dependency Impact Verdict:**
- **[VERIFIED FACT]:** `cloudflare_oauth_connections` currently has **zero** inbound SQLite `FOREIGN KEY` constraints from any table in `0001`–`0038` (`cloudflare_accounts.oauth_connection_id` is an unconstrained `TEXT` column).
- **[DESIGN RECOMMENDATION]:** Never rebuild `cloudflare_accounts` or duplicate `cf_account_id` rows per connection. Rebuilding `cloudflare_accounts` with `DROP TABLE` is blocked by `scripts/migrate-d1.ts:29` (no `PRAGMA foreign_keys = OFF`) and would trigger `ON DELETE CASCADE` across 20 operational tables if attempted carelessly. Keeping `cloudflare_accounts` as the stable parent row preserves 100% of downstream FKs.

---

## 4. Current OAuth Connection Ownership Model

Every defect below is a **[VERIFIED FACT]** from current source code, followed by its impact if left unchanged:

| Defect Area | File & Exact Line Reference | Current Behavior | Risk if Left Unchanged |
| :--- | :--- | :--- | :--- |
| **1. Silent `subject_id` Connection Overwrite** | `src/worker/routes/cloudflare-integrations.ts:1676-1687` | When `!consumedRow.target_connection_id && userInfo.sub`, `handleIntegrationCallback` queries `WHERE user_id = ? AND organization_id = ? AND subject_id = ? ORDER BY created_at DESC LIMIT 1` and overwrites that existing connection instead of creating a second connection. | A user cannot maintain two independent connections (e.g., narrow CI Workers token + broader Zone/Security token) for the same Cloudflare identity; creating the second silently mutates/replaces the first. |
| **2. 1:1 Pointer Clobbering on `cloudflare_accounts`** | `src/worker/routes/cloudflare-integrations.ts:2159, 2187, 2383-2391` | Callback unconditionally sets `cloudflare_accounts.oauth_connection_id = connectionId` for every authorized account. `GET /api/integrations/cloudflare/accounts` filters out any account where `acctRow.oauth_connection_id !== conn.id`. | Connection B overwrites Connection A's pointer on shared `cf_account_id` rows. Connection A loses its accounts in the UI/API, and if Connection B is later disconnected or switched to an API token, Connection A stays orphaned/hidden even though its token is valid. |
| **3. User-Scoped Integration vs Org-Scoped Account Mismatch** | `src/worker/routes/cloudflare-integrations.ts:694, 2321, 2533` vs `src/worker/routes/accounts.ts:337` & `src/worker/services/credentials.ts:138-145`; `0001:100` vs `0017:15` | `cloudflare-integrations.ts` isolates queries by `WHERE user_id = ? AND organization_id = ?` (`user_id` is `NOT NULL REFERENCES users(id) ON DELETE CASCADE`), whereas `accounts.ts` and `credentials.ts` operate across the entire `organization_id` (`created_by` is nullable `ON DELETE SET NULL`). | (a) Deleting a user (`DELETE FROM users`) cascades `cloudflare_oauth_connections`, silently breaking `cloudflare_accounts.oauth_connection_id` without clearing the pointer; (b) Member B connecting the same org `cf_account_id` via Integrations hijacks `cloudflare_accounts.oauth_connection_id`, making Member A's `accounts` endpoint disappear (`GET /api/integrations/cloudflare/accounts`) and silently changing which user's token runs org deployments! |
| **4. Dual Entrypoint Divergence (`/api/accounts/oauth/*` vs `/api/integrations/cloudflare/*`)** | `src/worker/routes/accounts.ts:1014, 1184` vs `src/worker/routes/cloudflare-integrations.ts:1660-2249` | `/api/accounts/oauth/callback` writes credentials directly to `cloudflare_accounts` with `oauth_connection_id = NULL`; `/api/integrations/cloudflare/callback` writes both `cloudflare_oauth_connections` and `cloudflare_accounts`. | Two OAuth flows create asymmetric records: `cloudflare_oauth_pending` flows cannot be managed as `cloudflare_oauth_connections` unless unified or explicitly scoped as standalone. |
| **5. Polymorphic `oauth_states.target_connection_id`** | `migrations/0017:7`; `src/worker/routes/accounts.ts:251, 1680-1685`; `src/worker/routes/cloudflare-integrations.ts:1161, 1665-1673` | `oauth_states.target_connection_id` holds a **`cloudflare_accounts.id`** when `flow_source = 'accounts'`, and a **`cloudflare_oauth_connections.id`** when `flow_source = 'integrations'`. | Ambiguous foreign key semantics prevent adding a single FK constraint to `target_connection_id`, complicating tooling, auditing, and cascade cleanup. |
| **6. Connection Telemetry Coupled to Account Rows** | `src/worker/routes/cloudflare-integrations.ts:370-578` | `sanitizeConnectionForClient()` calls `fetchLinkedAccountScopeMetaMap()`, which queries `cloudflare_accounts WHERE oauth_connection_id IN (...)` and defaults to `hasLinkedAccounts: false, inconsistent: true` (`:410-419`) if 0 accounts currently point back to `conn.id`. | Switching *one* `cloudflare_accounts` row to an API token or another OAuth connection causes the displaced `cloudflare_oauth_connections` record to report `unknown_unconfirmed` / `error` even when its own token and grants were never revoked. |

---

## 5. Proposed Migration 0039 Architecture

### 5.1 Core Design Principles

1. **[DESIGN RECOMMENDATION] Preserve `cloudflare_accounts` as Canonical Org Anchor:** Keep `UNIQUE(organization_id, cf_account_id)` and `id` unchanged so all 24 downstream FKs stay intact. `cloudflare_accounts.oauth_connection_id` becomes an explicitly validated **designated primary integration pointer** (nullable).
2. **[DESIGN RECOMMENDATION] Introduce `cloudflare_oauth_connection_accounts` N:M Junction Table:**
   - Uniqueness: `UNIQUE(connection_id, cloudflare_account_id)` prevents duplicate links between the same connection and account.
   - Primary designation: Partial unique index `WHERE is_primary_for_account = 1` guarantees at most **one** primary OAuth connection link per `cloudflare_account_id`, synchronized with `cloudflare_accounts.oauth_connection_id`.
   - Lifecycle states: `link_status IN ('active', 'error', 'expired', 'disconnected', 'revoked', 'superseded')` isolates per-account failures, revocations, or API-token supersession from sibling accounts on the same connection or sibling connections on the same account.
3. **[DESIGN RECOMMENDATION] Connection-Authoritative Scope Provenance & Distributed Locks:**
   - Persist all scope/provenance fields (`scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `granted_features_json`) directly on `cloudflare_oauth_connections`, `cloudflare_oauth_connection_accounts`, `cloudflare_accounts`, and (except `lost_scopes_json`/`granted_features_json` where account-specific) `cloudflare_oauth_pending`.
   - Add `refresh_lock_id`, `refresh_lock_until`, and `connection_label` to `cloudflare_oauth_connections` and index `(id, refresh_lock_until)` on both `cloudflare_oauth_connections` and `cloudflare_accounts`.
4. **[DESIGN RECOMMENDATION] De-overload `oauth_states` Target Columns:** Add typed `target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL` to `oauth_states` while retaining `target_connection_id` for `cloudflare_oauth_connections.id` (with a transitional read fallback in `accounts.ts` until `target_account_id` backfill completes).

### 5.2 Entity Relationship Diagram

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ USERS : "organization_members"
    ORGANIZATIONS ||--o{ CLOUDFLARE_ACCOUNTS : "owns (UNIQUE org_id, cf_account_id)"
    ORGANIZATIONS ||--o{ CLOUDFLARE_OAUTH_CONNECTIONS : "owns"
    USERS ||--o{ CLOUDFLARE_OAUTH_CONNECTIONS : "user_id (ON DELETE CASCADE)"
    ORGANIZATIONS ||--o{ OAUTH_STATES : "owns"
    ORGANIZATIONS ||--o{ CLOUDFLARE_OAUTH_PENDING : "owns"

    CLOUDFLARE_OAUTH_CONNECTIONS ||--o{ CLOUDFLARE_OAUTH_CONNECTION_ACCOUNTS : "composite FK (org_id, connection_id)"
    CLOUDFLARE_ACCOUNTS ||--o{ CLOUDFLARE_OAUTH_CONNECTION_ACCOUNTS : "composite FK (org_id, cloudflare_account_id)"
    CLOUDFLARE_OAUTH_CONNECTIONS |o--o{ CLOUDFLARE_ACCOUNTS : "primary oauth_connection_id (trigger-enforced same-org)"

    OAUTH_STATES }o--o| CLOUDFLARE_ACCOUNTS : "target_account_id (NEW)"
    OAUTH_STATES }o--o| CLOUDFLARE_OAUTH_CONNECTIONS : "target_connection_id (integrations)"
    CLOUDFLARE_OAUTH_PENDING }o--o| CLOUDFLARE_ACCOUNTS : "target_account_id (NEW)"
    CLOUDFLARE_OAUTH_PENDING }o--o| CLOUDFLARE_OAUTH_CONNECTIONS : "target_connection_id (NEW)"

    CLOUDFLARE_ACCOUNTS ||--o{ DOWNSTREAM_21_TABLES : "24 FKs preserved unchanged"
```

---

## 6. Proposed SQL Draft — DESIGN ONLY, NOT EXECUTED

> **UNEXECUTED DRAFT NOTICE:** The SQL below is strictly an architectural specification. **Do NOT commit as `migrations/0039_*.sql` or run against local/remote D1** until Section 16 decisions are approved and Phase 1F-B begins.  
> **D1 Safety Verification:** Verified in-memory (`node:sqlite` + `inspectMigrationSqlSafety()`) with `0` safety violations and `0` `PRAGMA foreign_key_check` errors. Uses zero `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, or `PRAGMA foreign_keys = OFF`.

### 6.1 Statement-by-Statement Specification & Draft SQL

#### Group A — Parent Composite Unique Indexes
- **Purpose:** SQLite composite foreign keys require the parent table to have a `UNIQUE` constraint/index on the exact referenced column tuple `(organization_id, id)`.
- **Dependencies:** Existing tables `cloudflare_accounts` (`0001`) and `cloudflare_oauth_connections` (`0017`). `id` is already `PRIMARY KEY`, so `(organization_id, id)` is guaranteed unique on all valid rows.
- **Compatibility Implications:** Purely additive read-optimized indexes; zero impact on existing queries or writes.

```sql
-- [DESIGN ONLY - NOT EXECUTED]
-- Group A: Parent composite unique indexes (prerequisites for composite FKs)
CREATE UNIQUE INDEX IF NOT EXISTS idx_cf_accounts_org_id
  ON cloudflare_accounts(organization_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_cf_oauth_conn_org_id
  ON cloudflare_oauth_connections(organization_id, id);
```

#### Group B — Enrich `cloudflare_oauth_connections`
- **Purpose:** Make `cloudflare_oauth_connections` self-sufficient for scope provenance, discrepancy tracking, user-attention state, feature grants, friendly multi-connection labeling, and distributed D1 CAS refresh locking.
- **Dependencies:** `cloudflare_oauth_connections` (`0017`). Provenance `CHECK` values match `CloudflareScopeResponseProvenance` in `src/integrations/cloudflare/oauth/scope-response.ts:12-17` (`'provider_explicit' | 'omitted_inferred' | 'explicit_empty' | 'provider_invalid' | 'unknown'`).
- **Compatibility Implications:** All new columns are either nullable or have `NOT NULL DEFAULT ...` constants, making `ALTER TABLE ADD COLUMN` instant in SQLite/D1 and 100% backwards-compatible with Phase 1F-A `INSERT`/`UPDATE` statements. `idx_cf_oauth_conn_refresh_lock` supports CAS lease lookups; `idx_cf_oauth_conn_org_user_subject` accelerates listing/lookup without enforcing uniqueness (allowing multiple connections per `subject_id`).

```sql
-- [DESIGN ONLY - NOT EXECUTED]
-- Group B: Enrich cloudflare_oauth_connections (scope provenance, discrepancy & refresh locks)
ALTER TABLE cloudflare_oauth_connections ADD COLUMN scope_grant_status TEXT;
ALTER TABLE cloudflare_oauth_connections ADD COLUMN scope_response_provenance TEXT CHECK (
  scope_response_provenance IS NULL OR
  scope_response_provenance IN ('provider_explicit', 'omitted_inferred', 'explicit_empty', 'provider_invalid', 'unknown')
);
ALTER TABLE cloudflare_oauth_connections ADD COLUMN scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0 CHECK (scope_confirmed_by_provider IN (0, 1));
ALTER TABLE cloudflare_oauth_connections ADD COLUMN needs_user_attention INTEGER NOT NULL DEFAULT 0 CHECK (needs_user_attention IN (0, 1));
ALTER TABLE cloudflare_oauth_connections ADD COLUMN missing_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_oauth_connections ADD COLUMN extra_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_oauth_connections ADD COLUMN rejected_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_oauth_connections ADD COLUMN lost_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_oauth_connections ADD COLUMN granted_features_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_oauth_connections ADD COLUMN refresh_lock_id TEXT;
ALTER TABLE cloudflare_oauth_connections ADD COLUMN refresh_lock_until TEXT;
ALTER TABLE cloudflare_oauth_connections ADD COLUMN connection_label TEXT;

CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_org_user_subject
  ON cloudflare_oauth_connections(organization_id, user_id, subject_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_refresh_lock
  ON cloudflare_oauth_connections(id, refresh_lock_until);
```

#### Group C — Enrich `cloudflare_accounts`
- **Purpose:** Persist explicit provenance, confirmation, attention flag, and discrepancy arrays directly on `cloudflare_accounts` (eliminating heuristic-only reconstruction in `deriveScopeGrantMetadata()`), and index existing `0015` lock columns (`refresh_lock_id`, `refresh_lock_until`).
- **Dependencies:** `cloudflare_accounts` (`0001`, `0015`).
- **Compatibility Implications:** Nullable/defaulted columns preserve all existing `SELECT *`, `INSERT`, and `UPDATE` paths; `idx_cf_accounts_refresh_lock` speeds standalone account-row CAS refresh lock acquisition (`oauth_connection_id IS NULL`).

```sql
-- [DESIGN ONLY - NOT EXECUTED]
-- Group C: Enrich cloudflare_accounts (explicit provenance & refresh-lock index)
ALTER TABLE cloudflare_accounts ADD COLUMN scope_response_provenance TEXT CHECK (
  scope_response_provenance IS NULL OR
  scope_response_provenance IN ('provider_explicit', 'omitted_inferred', 'explicit_empty', 'provider_invalid', 'unknown')
);
ALTER TABLE cloudflare_accounts ADD COLUMN scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0 CHECK (scope_confirmed_by_provider IN (0, 1));
ALTER TABLE cloudflare_accounts ADD COLUMN needs_user_attention INTEGER NOT NULL DEFAULT 0 CHECK (needs_user_attention IN (0, 1));
ALTER TABLE cloudflare_accounts ADD COLUMN extra_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_accounts ADD COLUMN rejected_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_accounts ADD COLUMN lost_scopes_json TEXT NOT NULL DEFAULT '[]';

CREATE INDEX IF NOT EXISTS idx_cf_accounts_refresh_lock
  ON cloudflare_accounts(id, refresh_lock_until);
```

#### Group D — Enrich `oauth_states`, `cloudflare_oauth_pending`, & Cleanup Indexes
- **Purpose:** Disambiguate `oauth_states.target_connection_id` by adding typed `target_account_id`; promote packed `cloudflare_oauth_pending.accounts_json.scopeMetadata` into first-class typed columns + target FKs; add `(expires_at, consumed_at)` cleanup indexes for both `cloudflare_oauth_pending` and `broker_oauth_pending` so `cleanupExpiredAuthRecords()` performs bounded indexed deletes.
- **Dependencies:** `oauth_states` (`0001`, `0017`), `cloudflare_oauth_pending` (`0013`), `broker_oauth_pending` (`0014`), `cloudflare_accounts`, `cloudflare_oauth_connections`.
- **Compatibility Implications:** Phase 1F-A handlers inserting `oauth_states` without `target_account_id` or `cloudflare_oauth_pending` without the new columns continue succeeding using defaults; Phase 1F-B dual-writes both typed columns and transitional JSON payloads.

```sql
-- [DESIGN ONLY - NOT EXECUTED]
-- Group D: Typed targets, pending provenance columns & cleanup indexes
ALTER TABLE oauth_states ADD COLUMN target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_oauth_states_target_conn
  ON oauth_states(target_connection_id);

ALTER TABLE cloudflare_oauth_pending ADD COLUMN requested_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_oauth_pending ADD COLUMN scope_grant_status TEXT;
ALTER TABLE cloudflare_oauth_pending ADD COLUMN scope_response_provenance TEXT CHECK (
  scope_response_provenance IS NULL OR
  scope_response_provenance IN ('provider_explicit', 'omitted_inferred', 'explicit_empty', 'provider_invalid', 'unknown')
);
ALTER TABLE cloudflare_oauth_pending ADD COLUMN scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0 CHECK (scope_confirmed_by_provider IN (0, 1));
ALTER TABLE cloudflare_oauth_pending ADD COLUMN needs_user_attention INTEGER NOT NULL DEFAULT 0 CHECK (needs_user_attention IN (0, 1));
ALTER TABLE cloudflare_oauth_pending ADD COLUMN missing_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_oauth_pending ADD COLUMN extra_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_oauth_pending ADD COLUMN rejected_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_oauth_pending ADD COLUMN target_account_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE SET NULL;
ALTER TABLE cloudflare_oauth_pending ADD COLUMN target_connection_id TEXT REFERENCES cloudflare_oauth_connections(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_cf_oauth_pending_cleanup
  ON cloudflare_oauth_pending(expires_at, consumed_at);

CREATE INDEX IF NOT EXISTS idx_broker_oauth_pending_cleanup
  ON broker_oauth_pending(expires_at, consumed_at);
```

#### Group E — N:M Junction Table `cloudflare_oauth_connection_accounts`
- **Purpose:** Enable N:M linkage between multiple `cloudflare_oauth_connections` and `cloudflare_accounts` within an organization, store per-account-link scope/provenance/probe/lifecycle state, and guarantee DB-level composite tenant isolation and single-primary designation.
- **Dependencies:** Requires Group A (`idx_cf_accounts_org_id`, `idx_cf_oauth_conn_org_id`) to exist **before** `CREATE TABLE` so SQLite validates the composite `FOREIGN KEY` targets.
- **Compatibility Implications:** Purely additive table; does not affect existing Phase 1F-A queries until Phase 1F-B dual-write/dual-read activates.

```sql
-- [DESIGN ONLY - NOT EXECUTED]
-- Group E: N:M Junction table cloudflare_oauth_connection_accounts
CREATE TABLE IF NOT EXISTS cloudflare_oauth_connection_accounts (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  connection_id TEXT NOT NULL,
  cloudflare_account_id TEXT NOT NULL,
  cf_account_id TEXT NOT NULL,
  cf_account_name TEXT,
  cf_account_type TEXT,
  link_status TEXT NOT NULL CHECK (
    link_status IN ('active', 'error', 'expired', 'disconnected', 'revoked', 'superseded')
  ) DEFAULT 'active',
  is_primary_for_account INTEGER NOT NULL DEFAULT 0 CHECK (is_primary_for_account IN (0, 1)),
  scope_grant_status TEXT,
  requested_scopes_json TEXT NOT NULL DEFAULT '[]',
  granted_scopes_json TEXT NOT NULL DEFAULT '[]',
  missing_scopes_json TEXT NOT NULL DEFAULT '[]',
  extra_scopes_json TEXT NOT NULL DEFAULT '[]',
  rejected_scopes_json TEXT NOT NULL DEFAULT '[]',
  lost_scopes_json TEXT NOT NULL DEFAULT '[]',
  scope_response_provenance TEXT CHECK (
    scope_response_provenance IS NULL OR
    scope_response_provenance IN ('provider_explicit', 'omitted_inferred', 'explicit_empty', 'provider_invalid', 'unknown')
  ),
  scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0 CHECK (scope_confirmed_by_provider IN (0, 1)),
  needs_user_attention INTEGER NOT NULL DEFAULT 0 CHECK (needs_user_attention IN (0, 1)),
  authorized_features_json TEXT NOT NULL DEFAULT '[]',
  permission_probe_json TEXT,
  last_permission_check_at TEXT,
  workers_read_verified INTEGER NOT NULL DEFAULT 0 CHECK (workers_read_verified IN (0, 1)),
  connected_at TEXT NOT NULL,
  last_verified_at TEXT,
  disconnected_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(connection_id, cloudflare_account_id),
  FOREIGN KEY (organization_id, connection_id)
    REFERENCES cloudflare_oauth_connections(organization_id, id)
    ON DELETE CASCADE,
  FOREIGN KEY (organization_id, cloudflare_account_id)
    REFERENCES cloudflare_accounts(organization_id, id)
    ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_accts_org_conn
  ON cloudflare_oauth_connection_accounts(organization_id, connection_id, link_status);

CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_accts_org_acct
  ON cloudflare_oauth_connection_accounts(organization_id, cloudflare_account_id, link_status);

CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_accts_org_cf_id
  ON cloudflare_oauth_connection_accounts(organization_id, cf_account_id, link_status);

CREATE UNIQUE INDEX IF NOT EXISTS idx_cf_oauth_conn_accts_primary_acct
  ON cloudflare_oauth_connection_accounts(cloudflare_account_id)
  WHERE is_primary_for_account = 1;
```

#### Group F — Deterministic Scrub & Idempotent Backfill
- **Purpose:** Clean pre-1F-A.8 stale/cross-org `oauth_connection_id` pointers **before** strict triggers are installed (preventing trigger rejections on later updates), normalize `cloudflare_accounts` provenance, conservatively backfill `cloudflare_oauth_connections` scope/provenance/features from linked accounts, and populate `cloudflare_oauth_connection_accounts` from valid `oauth_connection_id` pointers.
- **Dependencies:** Must execute after Groups A–E and **strictly before** Group G triggers.
- **Compatibility Implications:** Idempotent (`COALESCE`, `WHERE NOT EXISTS`, conservative rank aggregation matching `scopeGrantConservativeRank` at `cloudflare-integrations.ts:353-368`). Leaves standalone `oauth_connection_id IS NULL` rows intact (`created_by` nullable avoids violating `cloudflare_oauth_connections.user_id NOT NULL`). Zero row deletions.

```sql
-- [DESIGN ONLY - NOT EXECUTED]
-- Group F: Deterministic Scrub & Idempotent Backfill

-- F1. Scrub stale, broker, api_token, orphan, or cross-org oauth_connection_id pointers
UPDATE cloudflare_accounts
SET oauth_connection_id = NULL
WHERE oauth_connection_id IS NOT NULL
  AND (
    auth_type != 'oauth'
    OR COALESCE(connection_origin, 'direct') = 'broker'
    OR NOT EXISTS (
      SELECT 1 FROM cloudflare_oauth_connections c
      WHERE c.id = cloudflare_accounts.oauth_connection_id
        AND c.organization_id = cloudflare_accounts.organization_id
    )
  );

-- F2. Backfill cloudflare_accounts explicit provenance fields conservatively
UPDATE cloudflare_accounts
SET
  scope_response_provenance = COALESCE(
    scope_response_provenance,
    CASE
      WHEN scope_grant_status = 'provider_confirmed_full' THEN 'provider_explicit'
      WHEN scope_grant_status IN ('provider_confirmed_partial', 'partial') THEN 'provider_explicit'
      WHEN scope_grant_status IN ('omitted_identical_inferred', 'unknown_omitted') THEN 'omitted_inferred'
      WHEN scope_grant_status = 'explicit_empty_unconfirmed' THEN 'explicit_empty'
      WHEN scope_grant_status = 'invalid_provider_scope' THEN 'provider_invalid'
      ELSE 'unknown'
    END
  ),
  scope_confirmed_by_provider = CASE
    WHEN auth_type = 'oauth'
      AND status = 'connected'
      AND scope_grant_status IN ('provider_confirmed_full', 'provider_confirmed_partial', 'partial')
    THEN 1
    ELSE 0
  END,
  needs_user_attention = CASE
    WHEN auth_type = 'oauth'
      AND (
        status != 'connected'
        OR scope_grant_status IS NULL
        OR scope_grant_status != 'provider_confirmed_full'
      )
    THEN 1
    ELSE 0
  END
WHERE auth_type = 'oauth';

-- F3. Backfill connection-level scope_grant_status, granted_features_json & missing_scopes_json
UPDATE cloudflare_oauth_connections
SET
  scope_grant_status = COALESCE(
    scope_grant_status,
    (
      SELECT CASE MIN(
        CASE a.scope_grant_status
          WHEN 'explicit_empty_unconfirmed' THEN 1
          WHEN 'invalid_provider_scope' THEN 2
          WHEN 'omitted_identical_inferred' THEN 3
          WHEN 'unknown_omitted' THEN 3
          WHEN 'provider_confirmed_partial' THEN 4
          WHEN 'partial' THEN 4
          WHEN 'provider_confirmed_full' THEN 5
          ELSE 99
        END
      )
        WHEN 1 THEN 'explicit_empty_unconfirmed'
        WHEN 2 THEN 'invalid_provider_scope'
        WHEN 3 THEN 'omitted_identical_inferred'
        WHEN 4 THEN 'provider_confirmed_partial'
        WHEN 5 THEN 'provider_confirmed_full'
        ELSE NULL
      END
      FROM cloudflare_accounts a
      WHERE a.oauth_connection_id = cloudflare_oauth_connections.id
        AND a.organization_id = cloudflare_oauth_connections.organization_id
        AND a.auth_type = 'oauth'
        AND COALESCE(a.connection_origin, 'direct') != 'broker'
    )
  ),
  granted_features_json = CASE
    WHEN granted_features_json = '[]' THEN COALESCE(
      (
        SELECT a.authorized_features_json
        FROM cloudflare_accounts a
        WHERE a.oauth_connection_id = cloudflare_oauth_connections.id
          AND a.organization_id = cloudflare_oauth_connections.organization_id
        ORDER BY a.updated_at DESC
        LIMIT 1
      ),
      '[]'
    )
    ELSE granted_features_json
  END,
  missing_scopes_json = CASE
    WHEN missing_scopes_json = '[]' THEN COALESCE(
      (
        SELECT a.missing_scopes_json
        FROM cloudflare_accounts a
        WHERE a.oauth_connection_id = cloudflare_oauth_connections.id
          AND a.organization_id = cloudflare_oauth_connections.organization_id
          AND a.missing_scopes_json IS NOT NULL
        ORDER BY a.updated_at DESC
        LIMIT 1
      ),
      '[]'
    )
    ELSE missing_scopes_json
  END;

-- F4. Derive connection-level provenance, confirmation & user-attention flags
UPDATE cloudflare_oauth_connections
SET
  scope_response_provenance = COALESCE(
    scope_response_provenance,
    CASE
      WHEN scope_grant_status = 'provider_confirmed_full' THEN 'provider_explicit'
      WHEN scope_grant_status IN ('provider_confirmed_partial', 'partial') THEN 'provider_explicit'
      WHEN scope_grant_status IN ('omitted_identical_inferred', 'unknown_omitted') THEN 'omitted_inferred'
      WHEN scope_grant_status = 'explicit_empty_unconfirmed' THEN 'explicit_empty'
      WHEN scope_grant_status = 'invalid_provider_scope' THEN 'provider_invalid'
      ELSE 'unknown'
    END
  ),
  scope_confirmed_by_provider = CASE
    WHEN status = 'connected'
      AND scope_grant_status IN ('provider_confirmed_full', 'provider_confirmed_partial', 'partial')
    THEN 1
    ELSE 0
  END,
  needs_user_attention = CASE
    WHEN status != 'connected'
      OR scope_grant_status IS NULL
      OR scope_grant_status != 'provider_confirmed_full'
    THEN 1
    ELSE 0
  END;

-- F5. Populate junction links from existing active/valid primary oauth_connection_id pointers
INSERT INTO cloudflare_oauth_connection_accounts (
  id,
  organization_id,
  connection_id,
  cloudflare_account_id,
  cf_account_id,
  cf_account_name,
  cf_account_type,
  link_status,
  is_primary_for_account,
  scope_grant_status,
  requested_scopes_json,
  granted_scopes_json,
  missing_scopes_json,
  scope_response_provenance,
  scope_confirmed_by_provider,
  needs_user_attention,
  authorized_features_json,
  permission_probe_json,
  last_permission_check_at,
  workers_read_verified,
  connected_at,
  last_verified_at,
  disconnected_at,
  revoked_at,
  created_at,
  updated_at
)
SELECT
  lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' || substr('89ab', abs(random()) % 4 + 1, 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
  a.organization_id,
  a.oauth_connection_id,
  a.id,
  LOWER(a.cf_account_id),
  a.account_name,
  a.cf_account_type,
  CASE
    WHEN c.status = 'revoked' THEN 'revoked'
    WHEN c.status = 'disconnected' OR a.status = 'disconnected' THEN 'disconnected'
    WHEN c.status = 'expired' OR a.status = 'expired' THEN 'expired'
    WHEN c.status = 'error' OR a.status = 'error' THEN 'error'
    ELSE 'active'
  END,
  1,
  COALESCE(a.scope_grant_status, c.scope_grant_status),
  COALESCE(a.requested_scopes_json, c.requested_scopes_json, '[]'),
  COALESCE(a.granted_scopes_json, c.granted_scopes_json, '[]'),
  COALESCE(a.missing_scopes_json, c.missing_scopes_json, '[]'),
  COALESCE(a.scope_response_provenance, c.scope_response_provenance, 'unknown'),
  CASE
    WHEN c.status = 'connected' AND a.status = 'connected'
      AND COALESCE(a.scope_confirmed_by_provider, c.scope_confirmed_by_provider, 0) = 1
    THEN 1
    ELSE 0
  END,
  CASE
    WHEN c.status != 'connected' OR a.status != 'connected'
      OR COALESCE(a.needs_user_attention, c.needs_user_attention, 1) = 1
    THEN 1
    ELSE 0
  END,
  COALESCE(a.authorized_features_json, c.granted_features_json, '[]'),
  a.permission_probe_json,
  a.last_permission_check_at,
  CASE WHEN a.status = 'connected' THEN 1 ELSE 0 END,
  COALESCE(c.connected_at, a.created_at),
  a.last_verified_at,
  c.disconnected_at,
  c.revoked_at,
  a.created_at,
  a.updated_at
FROM cloudflare_accounts a
JOIN cloudflare_oauth_connections c
  ON c.id = a.oauth_connection_id
 AND c.organization_id = a.organization_id
WHERE a.oauth_connection_id IS NOT NULL
  AND a.auth_type = 'oauth'
  AND COALESCE(a.connection_origin, 'direct') != 'broker'
  AND NOT EXISTS (
    SELECT 1 FROM cloudflare_oauth_connection_accounts j
    WHERE j.connection_id = a.oauth_connection_id
      AND j.cloudflare_account_id = a.id
  );
```

#### Group G — DB-Level Tenant & Pointer Integrity Triggers
- **Purpose:** Enforce Phase 1F-A.8 invariants at the D1 engine layer: (a) `cloudflare_accounts.oauth_connection_id` can only point to a same-org `cloudflare_oauth_connections` row when `auth_type = 'oauth'` and `connection_origin != 'broker'`; (b) deleting a `cloudflare_oauth_connections` row (including `users` `ON DELETE CASCADE`) nullifies `cloudflare_accounts.oauth_connection_id` instead of leaving dangling pointers; (c) `cloudflare_oauth_connection_accounts` rows match `cloudflare_accounts.cf_account_id` + `organization_id` and keep ownership identity immutable.
- **Dependencies:** Must run after Group F so legacy dirty rows are already scrubbed before triggers activate.
- **Compatibility Implications:** Compatible with all Phase 1F-A.8/A.9 writes; blocks accidental future bugs (`api_token`/`broker` retaining `oauth_connection_id`, cross-org assignments).

```sql
-- [DESIGN ONLY - NOT EXECUTED]
-- Group G: DB-level tenant & pointer integrity triggers

-- G1. Enforce oauth_connection_id validity on INSERT and UPDATE
CREATE TRIGGER IF NOT EXISTS trg_cf_accounts_oauth_ptr_insert
  BEFORE INSERT ON cloudflare_accounts
  WHEN NEW.oauth_connection_id IS NOT NULL
  BEGIN
    SELECT CASE
      WHEN NEW.auth_type != 'oauth' OR COALESCE(NEW.connection_origin, 'direct') = 'broker'
      THEN RAISE(ABORT, 'oauth_connection_id is only permitted for direct OAuth cloudflare_accounts')
      WHEN NOT EXISTS (
        SELECT 1 FROM cloudflare_oauth_connections c
        WHERE c.id = NEW.oauth_connection_id
          AND c.organization_id = NEW.organization_id
      )
      THEN RAISE(ABORT, 'oauth_connection_id must belong to the same organization')
    END;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_accounts_oauth_ptr_update
  BEFORE UPDATE OF oauth_connection_id, auth_type, connection_origin, organization_id ON cloudflare_accounts
  WHEN NEW.oauth_connection_id IS NOT NULL
  BEGIN
    SELECT CASE
      WHEN NEW.auth_type != 'oauth' OR COALESCE(NEW.connection_origin, 'direct') = 'broker'
      THEN RAISE(ABORT, 'oauth_connection_id is only permitted for direct OAuth cloudflare_accounts')
      WHEN NOT EXISTS (
        SELECT 1 FROM cloudflare_oauth_connections c
        WHERE c.id = NEW.oauth_connection_id
          AND c.organization_id = NEW.organization_id
      )
      THEN RAISE(ABORT, 'oauth_connection_id must belong to the same organization')
    END;
  END;

-- G2. Emulate ON DELETE SET NULL on cloudflare_accounts.oauth_connection_id (incl. user cascade)
CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_clear_acct_ptr_delete
  BEFORE DELETE ON cloudflare_oauth_connections
  BEGIN
    UPDATE cloudflare_accounts
    SET oauth_connection_id = NULL
    WHERE oauth_connection_id = OLD.id;
  END;

-- G3. Validate cf_account_id consistency & freeze junction ownership identity
CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_accts_validate_insert
  BEFORE INSERT ON cloudflare_oauth_connection_accounts
  BEGIN
    SELECT CASE
      WHEN NOT EXISTS (
        SELECT 1 FROM cloudflare_accounts a
        WHERE a.id = NEW.cloudflare_account_id
          AND a.organization_id = NEW.organization_id
          AND LOWER(a.cf_account_id) = LOWER(NEW.cf_account_id)
      )
      THEN RAISE(ABORT, 'Junction row cf_account_id and organization_id must match cloudflare_accounts')
    END;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_accts_validate_update
  BEFORE UPDATE ON cloudflare_oauth_connection_accounts
  BEGIN
    SELECT CASE
      WHEN NEW.organization_id != OLD.organization_id
        OR NEW.connection_id != OLD.connection_id
        OR NEW.cloudflare_account_id != OLD.cloudflare_account_id
        OR LOWER(NEW.cf_account_id) != LOWER(OLD.cf_account_id)
      THEN RAISE(ABORT, 'Junction row tenant/connection/account identity is immutable')
    END;
  END;
```

---

## 7. Composite Tenant-Isolation Design

- **[DESIGN RECOMMENDATION] Composite Foreign Keys Without Table Rebuilds:**
  SQLite (including Cloudflare D1) allows `FOREIGN KEY (colA, colB) REFERENCES parent(colA, colB)` whenever the parent has a `UNIQUE` index on `(colA, colB)`. Adding `idx_cf_accounts_org_id` and `idx_cf_oauth_conn_org_id` enables `cloudflare_oauth_connection_accounts` to enforce:
  - `FOREIGN KEY (organization_id, connection_id) REFERENCES cloudflare_oauth_connections(organization_id, id) ON DELETE CASCADE`
  - `FOREIGN KEY (organization_id, cloudflare_account_id) REFERENCES cloudflare_accounts(organization_id, id) ON DELETE CASCADE`
  This was verified in-memory via `node:sqlite` (`PRAGMA foreign_keys = ON`): inserting a junction link pairing Org A's `connection_id` with Org B's `cloudflare_account_id` immediately fails with `FOREIGN KEY constraint failed`.
- **[VERIFIED FACT] `PRAGMA foreign_keys` Constraint:** Cloudflare D1 enforces foreign keys and ignores `PRAGMA foreign_keys = OFF` toggles inside migration transactions (`scripts/migrate-d1.ts:29-31`). By using additive `UNIQUE INDEX`es + new junction table rather than rebuilding `cloudflare_accounts`, all 24 existing downstream FKs and `0037` triggers (`application_installations`, `application_installation_secrets`) remain untouched and valid.
- **[DESIGN RECOMMENDATION] Multi-Layer Isolation:**
  1. *Engine Layer:* Composite FKs + `trg_cf_accounts_oauth_ptr_*` + `trg_cf_oauth_conn_accts_validate_*` + `trg_cf_oauth_conn_clear_acct_ptr_delete`.
  2. *Service/Route Layer:* Every `cloudflare_oauth_connections` and `cloudflare_oauth_connection_accounts` query continues binding `organization_id = ?` (and `user_id = ?` where user-owned), protected by `authMiddleware()`, `requirePermission('accounts.read'|'accounts.write')`, and `requireVerifiedEmail('sensitive')`.
  3. *Primary Pointer Synchronization:* Whenever `cloudflare_accounts.oauth_connection_id` is set to `connId`, Phase 1F-B updates `is_primary_for_account = 0` on prior links for that `cloudflare_account_id` and `is_primary_for_account = 1` on `(connId, accountId)` in the same `DB.batch()`.

---

## 8. Connection-Level Permission and Scope Provenance

### 8.1 Scope Placement Across Schema Layers (`[DESIGN RECOMMENDATION]`)

Every field below maps 1:1 to `CloudflareTokenScopeResponseResolution` (`src/integrations/cloudflare/oauth/scope-response.ts:19-33`), removing heuristic inference across disconnected tables:

| Column Name | Enum / Format | `cloudflare_oauth_connections` | `cloudflare_oauth_connection_accounts` | `cloudflare_accounts` | `cloudflare_oauth_pending` | Authoritative Source & Rationale |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `scope_grant_status` | `CloudflareScopeGrantStatus` | **NEW** (authoritative for connection) | **NEW** (effective for this conn+acct link) | Existing (`0014`) | **NEW** (replaces JSON pack) | Connection holds token grant status; link/account reflects active link vs per-account probe/downgrade block; pending holds token exchange outcome prior to account selection. |
| `scope_response_provenance` | `'provider_explicit' \| 'omitted_inferred' \| 'explicit_empty' \| 'provider_invalid' \| 'unknown'` | **NEW** | **NEW** | **NEW** | **NEW** | Distinguishes RFC 6749 omitted `scope` (`omitted_inferred`) from explicit provider grants (`provider_explicit`) and explicit empty grants (`explicit_empty`). |
| `scope_confirmed_by_provider` | `INTEGER (0 \| 1)` | **NEW** | **NEW** | **NEW** | **NEW** | Explicit boolean (`1` only when active AND `provenance = 'provider_explicit'`). Gate to `0` in DTOs whenever inactive (`1F-A.6`). |
| `needs_user_attention` | `INTEGER (0 \| 1)` | **NEW** | **NEW** | **NEW** | **NEW** | True whenever status is non-full, unconfirmed, inactive, or discrepancy arrays are non-empty. |
| `missing_scopes_json` | JSON `string[]` | **NEW** | **NEW** | Existing (`0014`) | **NEW** | Canonical requested scopes absent from effective grant. |
| `extra_scopes_json` | JSON `string[]` | **NEW** | **NEW** | **NEW** | **NEW** | Canonical scopes returned by Cloudflare outside `requested_scopes_json`. |
| `rejected_scopes_json` | JSON `string[]` | **NEW** | **NEW** | **NEW** | **NEW** | Unrecognized/malformed tokens discarded against canonical 384-scope set (`CLOUDFLARE_SCOPE_SET`). |
| `lost_scopes_json` | JSON `string[]` | **NEW** | **NEW** | **NEW** | *Omitted* | Previously granted scopes lost on upgrade/refresh. Computed **after** target selection in `/oauth/confirm` per chosen `cloudflare_accounts` / connection target (`accounts.ts:2231-2242`), not on raw pending receipt. |
| `granted_features_json` / `authorized_features_json` | JSON `string[]` | **NEW** (`granted_features_json`) | **NEW** (`authorized_features_json`) | Existing (`authorized_features_json`, `0017`) | *Omitted* | Derived via `evaluateGrantedFeatureAccess(effectiveGrantedScopes)`. Gated to `[]` in DTOs when inactive (`1F-A.6`). |
| `requested_scopes_json` / `granted_scopes_json` | JSON `string[]` | Existing (`0017`) | **NEW** | Existing (`0013`, `0014`) | **NEW** (`requested_scopes_json`; existing `scopes` kept for compat) | Token-level grant lists stored cleanly on connection + mirrored to active primary link/account. |

### 8.2 Connection vs Account DTO Projection Rule

- **[VERIFIED FACT]:** `sanitizeConnectionForClient()` (`cloudflare-integrations.ts:481-578`) currently sets `scopeGrantStatus: 'unknown_unconfirmed'`, `hasActivePermissions: false`, and `needsUserAttention: true` if `fetchLinkedAccountScopeMetaMap()` returns zero matching `cloudflare_accounts` rows (`:410-419, 506-518`).
- **[DESIGN RECOMMENDATION]:** In Phase 1F-B, `sanitizeConnectionForClient()` reads `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, and `granted_features_json` **directly from `cloudflare_oauth_connections`** joined with **`cloudflare_oauth_connection_accounts`** (falling back to `cloudflare_accounts` only when migrated columns are `NULL`).
- If Connection A is still `status = 'connected'` with valid tokens and `scope_confirmed_by_provider = 1`, switching `cloudflare_accounts.oauth_connection_id` to Connection B or an API token transitions Connection A's junction link (`is_primary_for_account = 0, link_status = 'superseded'`), **preserving Connection A's true status and scope provenance** instead of corrupting it into `unknown_unconfirmed` / `error`.
- Phase 1F-A.6 gating remains mandatory on all DTOs: whenever `status IN ('disconnected', 'revoked', 'error', 'expired')`, `tokenHealth === 'expired'`, or `scopeGrantStatus IN ('explicit_empty_unconfirmed', 'invalid_provider_scope')`, DTOs emit `hasActivePermissions: false`, `grantedScopes: []`, `grantedFeatures: []`, `scopeConfirmedByProvider: false`, `needsUserAttention: true`, and preserve historical scopes solely under `historicalGrantedScopes` / `historicalScopeGrantStatus`.

---

## 9. Distributed Refresh Lock Algorithm

### 9.1 Verified Baseline & D1 Precedent

- **[VERIFIED FACT]:** `credentials.ts:70` uses an in-memory `Map<string, Promise<string>>` (`inFlightTokenRefreshes`) keyed by `account.id`. Across Cloudflare Worker isolates, concurrent requests (or concurrent calls to `POST /api/integrations/cloudflare/refresh` and `POST /api/accounts/:id/quick-connect`, neither of which touches `inFlightTokenRefreshes`) can race on the same single-use Cloudflare refresh token.
- **[VERIFIED FACT]:** `src/worker/services/broker-installation.ts:694-826` provides ClareOS's proven D1 CAS lease pattern (`rotation_lock_id`, `rotation_lock_until`, 30s TTL, fenced `WHERE ... AND rotation_lock_id = ?`, `meta.changes` check, and `finally` fenced release).

### 9.2 Lock Target Resolution (`[DESIGN RECOMMENDATION]`)

1. **Direct integration OAuth (`oauth_connection_id IS NOT NULL` or caller from `cloudflare-integrations.ts`):** Lock **exclusively** on `cloudflare_oauth_connections(id, refresh_lock_id, refresh_lock_until)` because a single refresh token serves `1..N` linked `cloudflare_accounts` rows. Locking per account would let two accounts on the same connection spend the same refresh token concurrently.
2. **Legacy/standalone account-row OAuth (`oauth_connection_id IS NULL`):** Fallback lock on `cloudflare_accounts(id, refresh_lock_id, refresh_lock_until)` (`0015_broker_hardening.sql:18-19`).

### 9.3 Eight-Stage D1 CAS Refresh Lease Algorithm

```text
Constants:
  LOCK_TTL_SECONDS = 30
  WAIT_MAX_MS = 8_000
  POLL_BACKOFF_MS = [120, 220, 350, 500, 750, 1000]  // + random jitter 0..50ms
  PROACTIVE_REFRESH_WINDOW_MS = 120_000

1. LOCKLESS FAST-PATH PRE-CHECK:
   - Read target row (connection if locked by connectionId, else account).
   - If status IN ('revoked', 'disconnected') -> fail closed (reauth required).
   - If not forced refresh AND status == 'connected' AND token_expires_at - now > 120s
     AND encrypted_access_token present:
       decrypt and return access_token immediately (0 D1 writes).
   - Optional L1 optimization: check isolate-local Map keyed by lock target (`conn:<id>` or `acct:<id>`).

2. ATOMIC CAS LEASE ACQUISITION (single conditional D1 UPDATE):
   lockId = generateUuid()
   nowIso = now()
   lockUntilIso = now() + LOCK_TTL_SECONDS
   UPDATE <target_table>
      SET refresh_lock_id = :lockId,
          refresh_lock_until = :lockUntilIso,
          updated_at = :nowIso
    WHERE id = :targetId
      AND organization_id = :orgId
      AND status NOT IN ('revoked', 'disconnected')
      AND (refresh_lock_until IS NULL OR refresh_lock_until <= :nowIso)

3. CONTENTION / BACKOFF PATH (if meta.changes === 0):
   - Loop up to WAIT_MAX_MS:
     a. Sleep next POLL_BACKOFF_MS[i] + random(0..50ms).
     b. Re-read target row from D1.
     c. If row missing or status IN ('revoked', 'disconnected') -> abort (never refresh).
     d. If status == 'error' and updated_at >= waitStartAt -> surface refresh error.
     e. If status == 'connected' AND token_expires_at > now + 120s AND encrypted_access_token present:
        -> decrypt and return newly persisted access_token (winner isolate already refreshed!).
     f. If refresh_lock_until IS NULL OR refresh_lock_until <= now():
        -> retry Step 2 CAS acquire within remaining WAIT_MAX_MS budget.
   - If WAIT_MAX_MS exhausted:
     -> throw retryable ConflictError (`409` / `OAUTH_REFRESH_IN_PROGRESS`), never making an unlocked /oauth2/token call.

4. RE-READ & DOUBLE-CHECK UNDER LOCK (if meta.changes === 1):
   - Re-read target row (`encrypted_access_token`, `encrypted_refresh_token`, `token_expires_at`, `status`, scope columns).
   - If status became 'revoked' or 'disconnected' -> release lock (Step 8) and abort.
   - If non-forced auto-refresh AND status == 'connected' AND token_expires_at > now + 120s:
     -> another worker finished just before Step 2 succeeded; release lock cleanly (Step 8) and return decrypted token.
   - If `encrypted_refresh_token` missing -> fenced update `status = 'expired'` + clear lock, abort.

5. UPSTREAM CLOUDFLARE `/oauth2/token` & SCOPE EVALUATION (1 call under lock):
   - Call Cloudflare `refreshOAuthToken()`.
   - If HTTP transport/auth failure:
     * Determine `nextStatus = (400/401/403 ? 'expired' : 'error')`.
     * Commit fenced batch preserving existing encrypted tokens + clearing `refresh_lock_id = NULL, refresh_lock_until = NULL`.
     * Throw error.
   - Run `resolveCloudflareTokenScopeResponse({ providerScope, requestedScopes, previousGrantedScopes, omittedFallbackScopes })`.
   - If `scopeResolution.failClosed === true` (Phase 1F-A.4 compliance):
     * Preserve `encrypted_access_token`, `access_token_iv`, `encrypted_refresh_token`, `refresh_token_iv`, `token_expires_at`, `key_version`.
     * Fenced batch: set `status = 'error'`, zero active scopes/features, record `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`, `missing_scopes_json`, `rejected_scopes_json`, and clear lock **last** (`WHERE id = :targetId AND refresh_lock_id = :lockId`).
     * Return 422 / `INVALID_REFRESH_SCOPE`.

6. OPTIONAL PROBE & TTL EXTENSION (Quick-Connect):
   - For `POST /api/accounts/:id/quick-connect`, probe `cf.listWorkerScripts(refreshed.access_token, cfAccountId)` before committing if needed.
   - Check `remainingTtlMs = new Date(lockUntilIso).getTime() - Date.now()`. If `< 5_000`, extend lease (`UPDATE ... SET refresh_lock_until = now()+30s WHERE id = :targetId AND refresh_lock_id = :lockId AND status NOT IN ('revoked','disconnected')`); if `changes === 0`, abort fenced before writing tokens!

7. FENCED ATOMIC COMMIT + LOCK RELEASE (CRITICAL D1 BATCH ORDERING):
   - **D1 Batch Caveat ([VERIFIED FACT]):** Because SQLite/D1 `DB.batch()` executes subsequent statements even if an earlier `UPDATE ... WHERE refresh_lock_id = :lockId` matches `0` rows (`src/runtime/d1-sqlite.ts:192-215`), every secondary statement MUST include an `EXISTS` lock-ownership guard, and the lock-clearing statement on `<target_table>` MUST execute **LAST** in the batch:
     * Statement 1 (`cloudflare_accounts`): `UPDATE cloudflare_accounts SET ... WHERE oauth_connection_id = :connId AND organization_id = :orgId AND auth_type = 'oauth' AND COALESCE(connection_origin, 'direct') != 'broker' AND status NOT IN ('revoked', 'disconnected') AND EXISTS (SELECT 1 FROM cloudflare_oauth_connections c WHERE c.id = :connId AND c.organization_id = :orgId AND c.refresh_lock_id = :lockId AND c.status NOT IN ('revoked', 'disconnected'))`
     * Statement 2 (`cloudflare_oauth_connection_accounts`): `UPDATE cloudflare_oauth_connection_accounts SET link_status = 'active', ... WHERE connection_id = :connId AND organization_id = :orgId AND link_status NOT IN ('disconnected', 'revoked') AND EXISTS (SELECT 1 FROM cloudflare_oauth_connections c WHERE c.id = :connId AND c.organization_id = :orgId AND c.refresh_lock_id = :lockId AND c.status NOT IN ('revoked', 'disconnected'))`
     * Statement 3 (LAST — `<target_table>`): `UPDATE cloudflare_oauth_connections SET ..., refresh_lock_id = NULL, refresh_lock_until = NULL WHERE id = :connId AND organization_id = :orgId AND refresh_lock_id = :lockId AND status NOT IN ('revoked', 'disconnected')`
   - Check `batchResults[last].meta?.changes === 1`. If `0`, lock was stolen after TTL expiry or connection was revoked/disconnected mid-flight -> **zero** rows in Statements 1–3 were modified; return fenced conflict error!

8. CRASH & FINALLY CLEANUP:
   - `finally`: Best-effort fenced release: `UPDATE <target_table> SET refresh_lock_id = NULL, refresh_lock_until = NULL WHERE id = :targetId AND organization_id = :orgId AND refresh_lock_id = :lockId`.
   - If the isolate crashes (`kill`, CPU limit exceeded) before `finally` runs, `refresh_lock_until` expires after 30s, allowing any subsequent isolate's Step 2 (`refresh_lock_until <= :nowIso`) to atomically steal and recover the lease.
```

---

## 10. Encryption Rotation and Cleanup Coverage

### 10.1 Complete Encrypted Columns Inventory (`migrations/0001`–`0038`)

**[VERIFIED FACT]:** Direct `grep` across all 38 migrations reveals **15 distinct tables** storing encrypted ciphertexts:

| Table | Encrypted Column(s) & IV(s) | Key Version Col | Covered by `encryption-rotation.ts`? | Notes / Sentinel Behavior |
| :--- | :--- | :---: | :---: | :--- |
| `users` (`0001:12-13`) | `mfa_secret_encrypted`, `mfa_secret_iv` | No | **YES** (`:205-212, 429-444`) | — |
| `cloudflare_accounts` (`0001:84-90`) | `encrypted_api_token`/`api_token_iv`, `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | `key_version` | **YES** (`:160-176, 329-373`) | — |
| `oauth_states` (`0001:114-115`) | `code_verifier_encrypted`, `code_verifier_iv` | No | **YES** (`:214-237, 446-480`) | Skips `[CONSUMED]` when `consumed_at IS NOT NULL` |
| `worker_bindings` (`0001:206-208`) | `encrypted_value`, `value_iv` | `key_version` | **YES** (`:178-185, 375-391`) | — |
| `project_git_triggers` (`0004:19-20`) | `encrypted_webhook_secret`, `webhook_secret_iv` | `key_version` | **YES** (`:187-194, 393-409`) | Partial — see row below |
| `alert_webhooks` (`0004:84-85`) | `encrypted_signing_secret`, `signing_secret_iv` | `key_version` | **YES** (`:196-203, 411-427`) | — |
| `user_oauth_states` (`0005:135-136`) | `code_verifier_encrypted`, `code_verifier_iv` | No | **YES** (`:239-246, 482-497`) | — |
| `worker_proxy_mappings` (`0004:4-5`, `0007:1-2`) | `jwt_secret_encrypted`/`iv`, `jwt_prev_secret_encrypted`/`iv` | No | **YES** (`:248-261, 499-526`) | — |
| **`cloudflare_oauth_connections`** (`0017:28-32`) | `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | `key_version` | **NO — OMITTED** | **CRITICAL:** Retiring `ENCRYPTION_KEY_PREVIOUS` / legacy D1 auto-key breaks all OAuth connections! |
| **`cloudflare_oauth_pending`** (`0013:35-39`) | `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | `key_version` | **NO — OMITTED** | **`accounts.ts:2332` sets `encrypted_access_token = '[CONSUMED]'`** (leaving `access_token_iv` non-empty); rotation MUST skip when `consumed_at IS NOT NULL`! |
| **`broker_oauth_states`** (`0014:37-41`) | `nonce_encrypted`/`nonce_iv`, `code_verifier_encrypted`/`code_verifier_iv` | `key_version` | **NO — OMITTED** | **`broker.ts:1343` sets both to `'[CONSUMED]'`**; rotation MUST skip when `consumed_at IS NOT NULL`! |
| **`broker_oauth_pending`** (`0014:78-82`) | `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | `key_version` | **NO — OMITTED** | **`broker.ts:1795` sets `encrypted_access_token = '[CONSUMED]'`**; rotation MUST skip when `consumed_at IS NOT NULL`! |
| **`broker_installations`** (`0014:16-20`, `0015:6-9`) | `installation_secret_encrypted`/`iv`, `verification_token_encrypted`/`iv`, `previous_installation_secret_encrypted`/`iv`, `pending_installation_secret_encrypted`/`iv` | `key_version` | **NO — OMITTED** | Note `installation_secret_encrypted` can hold `'[REVOKED]'` sentinel (`broker-installation.ts:780`); rotation must skip `[REVOKED]`. |
| **`project_git_triggers`** (`0018:21-22`) | `encrypted_github_token`, `github_token_iv` | `key_version` | **NO — OMITTED** | Table is scanned only for `encrypted_webhook_secret`; `encrypted_github_token` is missed! |
| **`cloudflare_turnstile_configs`** (`0020:7-8`) | `encrypted_secret_key`, `secret_key_iv` | *(check col)* | **NO — OMITTED** | Non-OAuth table omitted |
| **`ai_provider_credentials`** (`0021:12-13`) | `encrypted_secret`, `secret_iv` | *(check col)* | **NO — OMITTED** | Non-OAuth table omitted |
| **`project_build_runners`** (`0022:35-36`) | `encrypted_auth_token`, `auth_token_iv` | *(check col)* | **NO — OMITTED** | Non-OAuth table omitted |
| **`application_installation_secrets`** (`0036:90-91`) | `encrypted_value`, `value_iv` | *(check col)* | **NO — OMITTED** | Protected by `0037` triggers; non-OAuth table omitted |

- **[VERIFIED FACT]:** `retireLegacyD1AutoKey()` (`src/worker/services/encryption-rotation.ts:544-598`) relies on `verifyAllEncryptedSecrets()` returning `ok: true` before deleting legacy D1/KV auto-keys. Because `cloudflare_oauth_connections`, pending OAuth tables, and broker tables are omitted, `retireLegacyD1AutoKey()` can falsely report `ok: true` and delete the legacy key while leaving OAuth tokens permanently undecryptable!

### 10.2 Auth Cleanup & Cron Coverage (`src/worker/services/auth-cleanup.ts` & `wrangler.toml`)

- **[VERIFIED FACT]:** `wrangler.toml:45-46` triggers the Worker scheduled handler every 15 minutes (`*/15 * * * *`), which calls `cleanupExpiredAuthRecords(env)` (`src/worker/index.ts:416-418`).
- **[VERIFIED FACT]:** `cleanupExpiredAuthRecords()` (`src/worker/services/auth-cleanup.ts:87-226`) cleans 8 tables (`webauthn_challenges`, `email_verifications`, `password_resets`, `sessions`, **`oauth_states`**, **`user_oauth_states`**, `rate_limits`, `login_history`), **but omits**:
  1. `cloudflare_oauth_pending` (`0013:30-49`) — lacks `(expires_at, consumed_at)` index (added in Draft Migration 0039 Group D).
  2. `broker_oauth_states` (`0014:31-58`) — already has `idx_broker_oauth_states_expires(expires_at, consumed_at)`.
  3. `broker_oauth_pending` (`0014:60-90`) — lacks `(expires_at, consumed_at)` index (added in Draft Migration 0039 Group D).
- **[DESIGN RECOMMENDATION]:** Phase 1F-B must update `encryption-rotation.ts` (explicitly handling `[CONSUMED]`/`[REVOKED]` sentinels + `consumed_at IS NOT NULL`) across all OAuth/broker tables (and ideally the remaining 5 tables in a dedicated security hardening step) and extend `auth-cleanup.ts` to batch-purge expired/consumed rows from `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`.

---

## 11. Migration and Backfill Plan

### 11.1 Ordered Execution Sequence (`[DESIGN RECOMMENDATION]`)

1. **Step 1 — Create Parent Composite Unique Indexes:** (`idx_cf_accounts_org_id`, `idx_cf_oauth_conn_org_id`).
2. **Step 2 — Add Additive Columns & Lock/Cleanup Indexes:** On `cloudflare_oauth_connections`, `cloudflare_accounts`, `oauth_states`, `cloudflare_oauth_pending`, `broker_oauth_pending`.
3. **Step 3 — Create `cloudflare_oauth_connection_accounts` & Indexes:** Including partial unique primary index.
4. **Step 4 — Run Deterministic Scrub (`F1`):** Clear pre-1F-A.8 invalid `oauth_connection_id` values (`api_token`, `broker`, orphan, or cross-org) *before* creating triggers.
5. **Step 5 — Run Conservative Provenance & Connection Backfill (`F2`–`F4`):** Backfill provenance/confirmation/attention flags on `cloudflare_accounts` and `cloudflare_oauth_connections` using conservative lowest-rank aggregation (`scopeGrantConservativeRank`). Map legacy `'invalid_provider_scope'` -> `'provider_invalid'`.
6. **Step 6 — Populate Junction Rows (`F5`):** Idempotently insert `is_primary_for_account = 1` junction rows for valid `oauth_connection_id` links.
7. **Step 7 — Install Integrity Triggers (`G1`–`G3`):** Activate DB-level tenant and pointer enforcement.
8. **Step 8 — Deploy Synchronized `d1-bootstrap.ts` + Phase 1F-B Application Code:** Register `0039_*.sql` in `REQUIRED_MIGRATIONS` and `performBootstrap()`, enable D1 CAS lock, dual-write/dual-read, and optional TypeScript background reconciliation of historical secondary `authorized_account_ids_json` arrays.

### 11.2 Edge-Case Handling Matrix

| Existing Data Scenario | Handling in Migration 0039 / Backfill | Handling in Phase 1F-B Runtime |
| :--- | :--- | :--- |
| **Direct OAuth account with valid same-org `oauth_connection_id`** | Preserved; `is_primary_for_account = 1` junction row inserted with status/provenance mirrored from account/connection. | Dual-read/write maintains both connection/junction and designated `cloudflare_accounts.oauth_connection_id`. |
| **API Token account (`auth_type = 'api_token'`) with stale `oauth_connection_id`** | `F1` scrubs `oauth_connection_id = NULL` cleanly before triggers activate. | Trigger `G1` rejects future non-NULL `oauth_connection_id`; `PATCH`/`POST /token`/`bulk-import` mark prior junction links `superseded` and `is_primary_for_account = 0`. |
| **Broker OAuth account (`connection_origin = 'broker'`) with stale `oauth_connection_id`** | `F1` scrubs `oauth_connection_id = NULL`. | Trigger `G1` rejects `oauth_connection_id` on broker rows; `broker.ts` continues isolated operation. |
| **Standalone `/api/accounts/oauth` account (`oauth_connection_id IS NULL`) with `created_by = NULL` (deleted user)** | Provenance columns normalized (`F2`); **no synthetic `cloudflare_oauth_connections` row created in SQL** because `user_id` is `NOT NULL REFERENCES users(id)`. | `resolveAccountToken()` and `accounts.ts` continue operating natively when `oauth_connection_id IS NULL`, using `cloudflare_accounts` CAS lock columns from `0015`. |
| **Cross-org or orphan `oauth_connection_id`** | `F1` scrubs `oauth_connection_id = NULL` (zero rows deleted; downstream deployments preserved). | Trigger `G1` blocks cross-org assignment; `G2` prevents future orphan pointers on connection delete. |
| **Disconnected / revoked connections or accounts** | Provenance normalized with `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`; junction `link_status` mapped to `'disconnected'` / `'revoked'`. | Phase 1F-A.6 DTO gating returns `grantedScopes: []`, `hasActivePermissions: false`. |
| **Historical secondary links inside `authorized_account_ids_json` overwritten pre-0039** | **Deferred out of SQL backfill** (or guarded by `json_valid(c.authorized_account_ids_json) = 1`) to avoid SQLite `json_each()` errors on malformed JSON strings. | Idempotent Phase 1F-B TypeScript reconciler (`try/catch JSON.parse`) backfills secondary non-primary junction rows (`is_primary_for_account = 0`). |

---

## 12. Rollback and Recovery Strategy

- **[VERIFIED FACT]:** `scripts/migrate-d1.ts:25-31` prohibits `ALTER TABLE ... DROP COLUMN`, `PRAGMA foreign_keys = OFF`, and unsafe `DROP TABLE`.
- **[DESIGN RECOMMENDATION] Two-Tier Safe Rollback Plan:**
  1. **Tier 1 — Zero-Downtime Application Code Rollback (Preferred):** Because Migration 0039 preserves every existing column (`cloudflare_accounts.oauth_connection_id`, `encrypted_*`, `oauth_scopes`, `oauth_states.target_connection_id`), rolling back Worker code to Phase 1F-A.9 requires **no SQL rollback**. All 1F-A.9 queries operate identically against existing columns, and the new triggers only enforce invariants (`auth_type = 'oauth'`, non-broker, same-org) already obeyed by Phase 1F-A.8/A.9.
  2. **Tier 2 — Clean Schema Object Rollback (If Required Before Cutover):** Drop only additive triggers, junction table, and new indexes via a forward corrective migration (`0040_rollback_0039_objects.sql` with `DROP TRIGGER IF EXISTS ...`, `DROP INDEX IF EXISTS ...`) while leaving nullable/defaulted `ADD COLUMN` fields dormant—never executing `DROP COLUMN` or rebuilding `cloudflare_accounts` with 24 live downstream FKs.

---

## 13. Phase 1F-A Compatibility Matrix

| Phase 1F-A Control | Verified Anchor Paths | Migration 0039 & Phase 1F-B Interaction | Preservation / Adaptation Guarantee |
| :--- | :--- | :--- | :--- |
| **PKCE & Per-State Tx Cookies (1F-A.2/A.5)** | `cloudflare-integrations.ts:1104-1172, 1416-1563`; `accounts.ts:205-255, 1443-1613` | `oauth_states` adds `target_account_id` + index only | Preserve `txProofToken` HMAC binding, fail-closed session verification, atomic `RETURNING *`, and `finally` `[CONSUMED]` PKCE scrub. |
| **Fail-Closed Refresh Token Preservation (1F-A.4)** | `credentials.ts:281-374`; `cloudflare-integrations.ts:2670-2765`; `accounts.ts:2793-2916` | Strengthened by D1 CAS lock (`refresh_lock_id`) | Under `failClosed === true`, preserve `encrypted_access_token`, `access_token_iv`, `encrypted_refresh_token`, `refresh_token_iv`, `token_expires_at`, `key_version`, mark error, and release `refresh_lock_id`/`refresh_lock_until` atomically. |
| **Additive Grant & Downgrade Blocking (1F-A.5)** | `scope-response.ts:65-226`; `cloudflare-integrations.ts:1689-1761`; `accounts.ts:919-944, 1707-1770, 2223-2274` | Evaluated per target connection (`target_connection_id`) and/or target account (`target_account_id`) | Pass `previousGrantedScopes` as `omittedFallbackScopes`; block commit/pending-consumption (`409`) whenever `lostPreviouslyGrantedScopes.length > 0` on a connected upgrade. |
| **Atomic Pending Multi-Account Selection (1F-A.5)** | `accounts.ts:1732-1875, 2075-2456` | Typed columns added to `cloudflare_oauth_pending` | Dual-write typed columns + `accounts_json.scopeMetadata` during transition; keep `consumed_at IS NULL AND expires_at > ?` atomic guard and `[CONSUMED]` scrub. |
| **DTO Status & Provenance Gating (1F-A.6)** | `credentials.ts:700-946`; `cloudflare-integrations.ts:481-578, 2380-2466` | Extended to connection + junction `link_status` | Inactive (`disconnected`, `revoked`, `error`, `expired`) and fail-closed records ALWAYS emit `grantedScopes: []`, `grantedFeatures: []`, `hasActivePermissions: false`, `scopeConfirmedByProvider: false`, `needsUserAttention: true`. |
| **Auth Pointer Hygiene on Token/Broker Switch (1F-A.8)** | `accounts.ts:455, 612, 1014, 1184, 2625, 3338`; `broker.ts`; `credentials.ts:137-146` | **Enforced at DB level** by triggers `G1` & `G2` | Switching an account to `api_token` or `broker` clears `oauth_connection_id = NULL` and marks prior junction link `superseded`/`is_primary_for_account = 0` without destroying unrelated connections. |
| **Disconnect & Revoke Sibling Isolation (1F-A.8)** | `accounts.ts:3505-3675`; `cloudflare-integrations.ts:2909-3127` | Junction table models shared/multiple connections explicitly | Disconnecting/revoking Connection A updates Connection A + Connection A's junction rows; if Connection A was `oauth_connection_id`, follow Section 16 Decision #1; never revoke Connection B's token! |
| **Custom Redirect URI Precedence (1F-A.9)** | `src/worker/trusted-proxy.ts`; `accounts.ts:267-283`; `cloudflare-integrations.ts:283-299` | Unchanged | Explicit `CLOUDFLARE_OAUTH_REDIRECT_URI` precedence and `ALLOWED_CORS_ORIGINS` validation remain untouched. |

---

## 14. Security and Concurrency Threat Analysis

| Threat / Race Condition | Attack or Failure Vector | Proposed Control & Residual Risk |
| :--- | :--- | :--- |
| **T1. Dual-Isolate Refresh Token Burn (TOCTOU)** | Isolate A and Isolate B read `token_expires_at` concurrently (or call `resolveAccountToken` + `/integrations/cloudflare/refresh` + `/quick-connect` simultaneously) and both redeem Cloudflare's single-use refresh token. | Atomic D1 CAS acquire (`refresh_lock_until IS NULL OR <= now`) serializes all 3 refresh paths onto one holder; waiter isolates poll D1 and consume the winner's new access token without calling Cloudflare. |
| **T2. Stalled Isolate Overwriting Newer Tokens** | Isolate 1 stalls >30s after calling `/oauth2/token`; Isolate 2 steals expired lease and writes Token 2; Isolate 1 wakes up and writes Token 1. | Step 7 executes `WHERE refresh_lock_id = :lockId` LAST in `DB.batch()`, and guards Statements 1–2 with `AND EXISTS (... c.refresh_lock_id = :lockId)`. `0`-row match leaves Token 2 completely intact. |
| **T3. Mid-Refresh Revoke/Disconnect Resurrection** | User clicks `/revoke` or `/disconnect` while Isolate 1 is waiting on Cloudflare `/oauth2/token`; Isolate 1 finishes and resets `status = 'connected'`. | Every CAS acquire and Step 7 batch update enforces `AND status NOT IN ('revoked', 'disconnected')` + `AND link_status NOT IN ('revoked', 'disconnected')` on connection, account, and junction statements. |
| **T4. Cross-Tenant Junction / Pointer Injection** | Application bug attempts to link Org A's `cloudflare_oauth_connections.id` with Org B's `cloudflare_accounts.id`. | Rejected by DB composite FKs (`(organization_id, connection_id)`, `(organization_id, cloudflare_account_id)`), `trg_cf_accounts_oauth_ptr_*`, and `trg_cf_oauth_conn_accts_validate_*`. |
| **T5. Stale Pointer Leak Across Credential Switch** | Account switches to `api_token` or `broker`, retaining old `oauth_connection_id`; `/integrations/cloudflare/revoke` or refresh later overwrites the active API token account. | `trg_cf_accounts_oauth_ptr_update` aborts any non-null `oauth_connection_id` whenever `auth_type != 'oauth'` or `connection_origin = 'broker'`. |
| **T6. Encryption Key Rotation Bricking OAuth Connections** | Operator rotates `ENCRYPTION_KEY` and calls `retireLegacyD1AutoKey()`; `encryption-rotation.ts` misses `cloudflare_oauth_connections`, `cloudflare_oauth_pending`, `broker_*` tables. | Phase 1F-B extends `verifyAllEncryptedSecrets()` and `rotateAllEncryptedSecrets()` to all OAuth/broker tables before key retirement is permitted. |
| **T7. Pending Token Double-Spend / Cross-User Replay** | User A replays `/api/accounts/oauth/confirm` concurrently or User B attempts to consume User A's `pendingToken`. | Query binds `(token_hash, organization_id, user_id)`, atomic `consumed_at IS NULL AND expires_at > ?` guard protects account mutations, and expired/consumed rows are purged by `auth-cleanup.ts`. |
| **T8. `subject_id` Connection Hijack / Clobbering** | Same or different user reconnects a Cloudflare identity without `target_connection_id`, overwriting another purpose-built connection's scopes or tokens. | Phase 1F-B removes `subject_id` implicit reuse (`cloudflare-integrations.ts:1676-1687`) when `target_connection_id` is absent, creating an isolated connection + junction link. |

---

## 15. Regression and Migration Test Plan

Phase 1F-B implementation must include automated Vitest + SQLite D1 tests covering:

1. **Migration Manifest & Dirty-DB Upgrade Suite:**
   - Assert 39 files match `REQUIRED_MIGRATIONS`, `inspectMigrationSqlSafety` returns `[]`, and both fresh (`0001`→`0039`) and incremental (`0001`→`0038`→`0039`) upgrades produce zero `PRAGMA foreign_key_check` errors.
   - Seed dirty pre-0039 state (`api_token` + `broker` with stale `oauth_connection_id`, cross-org `oauth_connection_id`, orphan `oauth_connection_id`, `created_by IS NULL` standalone OAuth, `'invalid_provider_scope'`), apply `0039`, verify clean scrub/backfill and zero deleted accounts.
2. **DB Constraint & Trigger Enforcement Suite:**
   - Verify composite FK rejects cross-org `cloudflare_oauth_connection_accounts` insert.
   - Verify `trg_cf_accounts_oauth_ptr_*` rejects cross-org, `api_token`, and `broker` `oauth_connection_id` writes.
   - Verify `DELETE FROM cloudflare_oauth_connections` cascades junction rows and nullifies `cloudflare_accounts.oauth_connection_id` while preserving all 21 downstream resource/deployment tables.
   - Verify partial unique index rejects inserting a second `is_primary_for_account = 1` row for the same `cloudflare_account_id`.
3. **Multi-Connection Lifecycle & Isolation Suite:**
   - Authorize two independent connections (same user + two different users in the same org) for the same `cf_account_id` with distinct scope profiles; verify neither overwrites the other's connection or hides accounts in `GET /api/integrations/cloudflare/accounts`.
   - Disconnect/revoke Connection A; verify Connection B stays `active` and its tokens are never sent to Cloudflare `/oauth2/revoke`.
   - Switch `cloudflare_accounts` to an API token; verify Connection A retains its connection-level scope/provenance metadata while its junction link transitions to `superseded`.
4. **D1 CAS Refresh Lock Concurrency & Fencing Suite:**
   - Concurrent calls across `resolveAccountToken`, `POST /api/integrations/cloudflare/refresh`, and `POST /api/accounts/:id/quick-connect` issue exactly **1** upstream `/oauth2/token` HTTP call.
   - Simulate stalled isolate (>30s TTL expiration) followed by lease takeover by Isolate 2; verify Isolate 1's fenced commit (`0` rows) leaves Isolate 2's tokens untouched.
   - Verify `failClosed === true` preserves Phase 1F-A.4 tokens AND releases `refresh_lock_id`/`refresh_lock_until`.
   - Verify disconnect/revoke mid-refresh prevents status resurrection to `'connected'`.
5. **Encryption Rotation, Auth Cleanup & Phase 1F-A Regression Suite:**
   - Run `rotateAllEncryptedSecrets()` + `retireLegacyD1AutoKey()` with populated `cloudflare_oauth_connections`, `cloudflare_oauth_pending` (`[CONSUMED]` and unconsumed), and `broker_*` rows.
   - Run `cleanupExpiredAuthRecords()` verifying expired/consumed `cloudflare_oauth_pending` and `broker_oauth_*` rows are pruned while active rows remain.
   - Re-run existing `tests/` suite including `tests/cloudflare-oauth-and-sdk.test.ts` (1F-A.2 through 1F-A.9 compatibility).

---

## 16. Unresolved Product and Architecture Decisions

> **[UNRESOLVED QUESTION]:** The following **3 decisions** govern Phase 1F-B runtime semantics and UX contracts. Migration 0039's schema supports all alternatives cleanly, **but Phase 1F-B code implementation must not start until these 3 decisions are confirmed.**

### Decision 1 — Primary Account Pointer Behavior When Active Connection Is Disconnected or Revoked
- **Exact Question:** When Connection A (currently referenced by `cloudflare_accounts.oauth_connection_id`) is disconnected or revoked while another `active` org connection (Connection B) exists in `cloudflare_oauth_connection_accounts` for that same `cloudflare_account_id`, should ClareOS automatically fail over `cloudflare_accounts.oauth_connection_id` to Connection B, or mark `cloudflare_accounts` disconnected until an admin explicitly promotes Connection B?
- **Available Alternatives:**
  - *Option A (Explicit Admin Promotion — Conservative Default):* Set `cloudflare_accounts.status = 'disconnected'`, clear `oauth_connection_id = NULL`, mark Connection B's link intact/available, and require explicit operator selection (`POST /api/accounts/:id/select-connection`) to promote Connection B.
  - *Option B (Automatic Failover):* Automatically promote the newest `active` org connection with `workers_read_verified = 1` to `cloudflare_accounts.oauth_connection_id`.
- **Technical Consequences:** Option A avoids surprising background deployments with silent credential swaps; Option B maintains uninterrupted scheduled inventory sync (`syncAllConnectedAccounts`) when one org member leaves.
- **Security Implications:** Silent automatic failover (Option B) could switch automated Worker deployments from an admin's scoped CI connection to another member's over-scoped or under-scoped personal grant without audit attribution or consent. Option A preserves strict least-surprise authority boundaries.
- **Recommended Default:** **Option A (Explicit Admin Promotion).**
- **User Approval Required Before Implementation:** **YES.**

### Decision 2 — Unification of `/api/accounts/oauth/*` and `cloudflare_oauth_connections`
- **Exact Question:** In Phase 1F-B, should `/api/accounts/oauth/callback` and `/api/accounts/oauth/confirm` (`src/worker/routes/accounts.ts`) also create backing `cloudflare_oauth_connections` + `cloudflare_oauth_connection_accounts` rows (unifying both direct OAuth flows under one distributed lock and integration-management lifecycle), or continue creating standalone `cloudflare_accounts` rows with `oauth_connection_id = NULL`?
- **Available Alternatives:**
  - *Option A (Full Unification — Recommended Default):* Both `/api/accounts/oauth/*` and `/api/integrations/cloudflare/*` write a `cloudflare_oauth_connections` record + `cloudflare_oauth_connection_accounts` row(s) whenever authenticated `user_id` exists, keeping `oauth_connection_id IS NULL` only as legacy read fallback.
  - *Option B (Keep Separate Entrypoints):* Only `/api/integrations/cloudflare/*` creates `cloudflare_oauth_connections`; `/api/accounts/oauth/*` continues locking on `cloudflare_accounts` directly.
- **Technical Consequences:** Option A unifies refresh locking, scope provenance, multi-account selection, and revocation into a single connection model; Option B requires maintaining two distinct refresh/revocation paths (`oauth_connection_id` vs standalone account).
- **Security Implications:** Under Option A, if a user selects multiple accounts from a single `/api/accounts/oauth/confirm` grant sharing one Cloudflare refresh token, locking on the shared `cloudflare_oauth_connections` row prevents Account 1 and Account 2 from racing on the same refresh token. Option B leaves multi-account grants from `/api/accounts/oauth/confirm` vulnerable to per-account lock splitting!
- **Recommended Default:** **Option A (Full Unification).**
- **User Approval Required Before Implementation:** **YES.**

### Decision 3 — Cross-Member Integration Visibility Within an Organization
- **Exact Question:** Should `GET /api/integrations/cloudflare/accounts` and `GET /api/integrations/cloudflare/status` (`src/worker/routes/cloudflare-integrations.ts:694, 2321`) remain strictly user-scoped (`WHERE user_id = ? AND organization_id = ?`), or allow org admins (`super_admin` / `org_admin`) to inspect/promote sibling org members' connections in `cloudflare_oauth_connection_accounts`?
- **Available Alternatives:**
  - *Option A (Personal Management + Org-Admin Metadata Visibility — Recommended Default):* Only the owning `user_id` can trigger interactive OAuth upgrades/disconnections on their personal connection (`WHERE user_id = ?`), while org admins can view sanitized connection metadata (`subjectEmail`, `scopeGrantStatus`, `linkStatus`, `connectionId`) across the organization to manage `cloudflare_accounts.oauth_connection_id` primary selection.
  - *Option B (Strictly User-Isolated):* Keep all `/api/integrations/cloudflare/*` endpoints filtered by `user_id = ? AND organization_id = ?`, exposing only `cloudflare_accounts` status org-wide.
- **Technical Consequences:** Without Option A's admin metadata view, an org admin inspecting why a `cloudflare_accounts` row uses a specific `oauth_connection_id` owned by a colleague cannot see which colleague's connection or scope profile is bound.
- **Security Implications:** Never expose tokens/secrets (already stripped in `sanitizeConnectionForClient`). However, revealing another member's `subjectEmail` / scopes requires strict `requirePermission('accounts.read')` + org membership checks; personal disconnect/reauth mutations should remain gated by ownership or explicit admin override policy.
- **Recommended Default:** **Option A (Owner-mutated, Org-Admin read/pointer-selectable metadata).**
- **User Approval Required Before Implementation:** **YES.**

---

## 17. Final Go/No-Go Recommendation

### Assessment Summary
- **Design Completeness:** All current schema artifacts (`migrations/0001`–`0038`), downstream FK dependencies (24 FKs / 21 tables), ownership bugs, scope provenance requirements, D1 CAS concurrency/fencing edge cases, and encryption-rotation/auth-cleanup blind spots have been verified directly from source and validated in-memory (`node:sqlite` + `inspectMigrationSqlSafety()`).
- **Phase 1F-A Compatibility:** Preserved 100% across Phase 1F-A.2 through 1F-A.9 with zero breaking column drops, zero `PRAGMA foreign_keys = OFF`, and zero destructive data changes.
- **Blocking Prerequisites Before Phase 1F-B Code Execution:** Resolution of the **3 unresolved decisions in Section 16** and co-delivery of `encryption-rotation.ts` + `auth-cleanup.ts` fixes alongside Migration 0039 and `d1-bootstrap.ts`.

**VERDICT: `CONDITIONAL PASS`** — Architecture and Migration 0039 design are complete, safe for Cloudflare D1, and ready for Phase 1F-B implementation once the three decisions in Section 16 are confirmed.
