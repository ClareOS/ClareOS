# Phase 1F-B.0.3 — Migration 0039 Final Design Blocker Audit

> **Document Classification:** STRICTLY READ-ONLY FINAL BLOCKER AUDIT — **NOT EXECUTED / NOT IMPLEMENTED**  
> **Audited Design Specifications:**
> - `PHASE_1F_B0_2_MIGRATION_0039_FINAL_DESIGN_AUDIT.md` (primary authoritative specification under audit)
> - `PHASE_1F_B0_1_MIGRATION_0039_DESIGN_CORRECTIONS.md` (superseded intermediate revision)
> - `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md` (baseline design)
>
> **Verification Ground Truth:** ClareOS main repository (`migrations/0001_initial.sql` through `migrations/0038_cloudflare_oauth_permissions.sql`, `src/worker/*`, `src/integrations/*`, `src/components/*`, `src/runtime/d1-sqlite.ts`, `scripts/migrate-d1.ts`, `tests/*`, `wrangler.toml`).  
> **Mutation Guard:** Zero source files, existing migrations (`0001`–`0038`), `src/worker/d1-bootstrap.ts`, tests, configs, or workflows were modified; `migrations/0039_*.sql` was **not** created; zero SQL from proposed Migration 0039 was executed; zero databases, KV, R2, or Cloudflare resources were touched; and nothing was deployed.

---

## Epistemic Labeling Legend

- **`[VERIFIED FACT]`**: Directly observed in existing repository files, migrations (`0001`–`0038`), runtime TypeScript/TSX code, tests, or `PHASE_1F_B0_2_MIGRATION_0039_FINAL_DESIGN_AUDIT.md` with exact paths and line numbers.
- **`[STATIC DESIGN ANALYSIS]`**: Deterministic SQLite/D1 constraint, schema, trigger, runtime query, or test-execution behavior proven statically from observed SQL and TypeScript code.
- **`[PROPOSED DESIGN]`**: Unexecuted SQL or pseudocode currently specified in `PHASE_1F_B0_2_MIGRATION_0039_FINAL_DESIGN_AUDIT.md`.
- **`[RECOMMENDED CORRECTION]`**: Required design/code remediation to resolve an identified blocker (design guidance only; not implemented).

---

## 1. Executive Verdict

- **Overall Phase 1F-B Implementation Readiness Verdict:** **`FAIL` — NO-GO (PHASE 1F-B IMPLEMENTATION APPROVAL BLOCKED)**
- **Summary Decision Table:**

| Audit Area | Verdict | Core Conclusion |
| :--- | :--- | :--- |
| **Finding 1 — Account Refresh-Lock Schema & Shared Lease Compatibility** | **`FAIL` (Partial: Schema `PASS`, Shared Lease SQL/Timeout `FAIL`)** | `cloudflare_accounts.refresh_lock_id` and `refresh_lock_until` **already exist** (`0015:18-19`), and `B.0.2` Step 6 does **not** re-add them (`PASS`). However, `B.0.2` Section 7's shared `<target_table>` SQL assumes identical columns on `cloudflare_oauth_connections` and `cloudflare_accounts` even though their `status` `CHECK` constraints and feature/timestamp/scope columns are incompatible (`FAIL`), `CloudflareApiClient.refreshOAuthToken()` (`cloudflare-api.ts:537-579`) still lacks any `AbortController`/12s timeout (`FAIL`), and broker refresh (`credentials.ts:160-235`) remains unlocked. |
| **Finding 2 — Scope Provenance Integrity** | **`FAIL` (CRITICAL BLOCKER)** | Both `B.0.2` Step 7 (`F2`/`F3` at `:644-719`) and existing runtime code (`scope-response.ts:320-332`, `cloudflare-integrations.ts:346-351`) corrupt provenance: (1) `'unknown_omitted'` is promoted to `'omitted_identical_inferred'` / `'omitted_inferred'` (`isAuthoritative: true`), inventing RFC-6749 identical-grant certainty; (2) legacy broker `'full'` is unmapped and silently downgraded to `'unknown'`/`'unknown_unconfirmed'`; (3) legacy broker `'partial'` is unconditionally promoted to `'provider_confirmed_partial'` / `'provider_explicit'` (`scope_confirmed_by_provider = 1`) and swept into `F2` without filtering `connection_origin`; and (4) `F2`/`F3`/`F4` mishandle `NULL`/invalid JSON/`'[]'` contradictions. |
| **Finding 3 — Malformed Pending OAuth Quarantine** | **`FAIL` (CRITICAL BLOCKER)** | `B.0.2` Step 4 (`:398-492`) only checks `json_valid(p.accounts_json) = 0`, letting structurally malformed valid JSON (`'null'`, `'{}'`, `'[]'`, non-array `accounts`, invalid account entries) pass unquarantined; it copies `encrypted_access_token`, `encrypted_refresh_token`, IVs, and `consumed_at = NULL` **verbatim** without scrubbing ciphertext or introducing a quarantine state; and `accounts.ts:818-847, 2075-2195` fails open by returning HTTP `200` with `accounts: []` and fabricated `scopeGrantStatus: 'provider_confirmed_full'` / `scopeConfirmedByProvider: true`. |
| **Finding 4 — Reconciler Idempotency Test Correctness** | **`FAIL` (HIGH TEST SPEC BLOCKER)** | `B.0.2` `TC-MIG-03` (`:1198`) requires running **"Steps 1–11 twice consecutively"** on a dirty database. Steps 1–9 are one-time DDL/table-rebuild statements (`CREATE TABLE _mig0039_*`, `CREATE TABLE *_new`, and 20 `ALTER TABLE ... ADD COLUMN` calls) that deterministically fail on a second execution with `table ... already exists` and `duplicate column name` (also blocked by `_wm_migrations` and `scripts/migrate-d1.ts:33-40`). `TC-MIG-03` must be split into one-time DDL verification + `_wm_migrations` guard + Step 10/11 resumability and consecutive-run idempotency. |
| **Cross-Cutting Consistency & Readiness** | **`FAIL` (HIGH/MEDIUM BLOCKERS)** | 11-step DDL ordering, composite `ON DELETE NO ACTION` FKs, and acyclic triggers are sound (`PASS`), **but** all 11 current runtime write paths will fail or diverge until refactored (`FAIL`), `encryption-rotation.ts` scans only 7/17 tables fail-open via `listRowsSafe()` (`FAIL`), `auth-cleanup.ts` omits pending/broker tables (`FAIL`), and sibling-connection UI/endpoints do not yet exist (`FAIL`). |

---

## 2. Repository and Schema Baseline

All facts below were directly verified in the current repository prior to drafting this report:

1. **Migrations Baseline (`[VERIFIED FACT]`):**
   - Exactly **38 SQL migration files** exist under `/migrations/`: `0001_initial.sql` through `0038_cloudflare_oauth_permissions.sql`.
   - Zero `0039_*.sql` files exist. Zero `_mig*` or `*_new` tables exist in any migration.
   - `src/worker/d1-bootstrap.ts` registers 38 entries in `REQUIRED_MIGRATIONS` (`d1-bootstrap.ts:4-43`).
   - `scripts/migrate-d1.ts:139-148` enforces 1:1 parity between on-disk `/migrations/*.sql` and `REQUIRED_MIGRATIONS`, and `inspectMigrationSqlSafety()` (`scripts/migrate-d1.ts:12-87`) rejects `PRAGMA foreign_keys = OFF`, `IF NOT EXISTS` on `_mig*`/`*_new` tables, `INSERT OR IGNORE INTO *_new`, `TRUNCATE`, `DROP COLUMN`, and unbalanced `_mig*` staging tables not created/dropped in the same file.
   - `src/runtime/d1-sqlite.ts:279-358` tracks applied migrations in `_wm_migrations` (verifying checksums on re-runs and never executing an already-applied migration twice).
   - `wrangler.toml` sets `DISABLE_RUNTIME_MIGRATIONS = "true"` in default, preview, and production environments (`wrangler.toml:50, 77, 104`).
2. **Existing Cloudflare OAuth & Account Tables (`[VERIFIED FACT]`):**
   - `cloudflare_accounts` (`migrations/0001_initial.sql:75-104`, extended by `0013:25-28`, `0014:92-104`, `0015:18-19`, `0017:9-10`, `0038` no alterations): contains `refresh_lock_id TEXT`, `refresh_lock_until TEXT` (`0015:18-19`), `connection_origin`, `scope_grant_status`, `requested_scopes_json`, `missing_scopes_json`, `granted_scopes_json`, `oauth_connection_id`, `authorized_features_json`, `status CHECK ('connected','disconnected','error','expired','pending')` (`0001:82`).
   - `oauth_states` (`0001:109-123`, `0008:19-20`, `0017:3-7`): contains `flow_source`, `requested_features_json`, `select_accounts`, `response_mode`, `target_connection_id TEXT` (polymorphically reused for `targetAccountId` in `accounts.ts:238, 251`).
   - `cloudflare_oauth_pending` (`0013:30-49`): lacks typed scope columns, lacks `target_account_id`/`target_connection_id`, lacks quarantine columns, and has `idx_cf_oauth_pending_org ON cloudflare_oauth_pending(organization_id, expires_at)`.
   - `cloudflare_oauth_connections` (`0017:12-46`): contains `status CHECK ('connected','expired','revoked','disconnected','error')`, `requested_scopes_json`, `granted_scopes_json`, `requested_features_json`, `authorized_account_ids_json`, `authorized_accounts_json`, `last_synced_at`, `last_refreshed_at`, but lacks `scope_grant_status`, provenance/discrepancy/feature columns, and `refresh_lock_*`.
   - `broker_oauth_pending` (`0014:60-90`, `0015:23`): enforces `scope_grant_status TEXT NOT NULL CHECK (scope_grant_status IN ('full', 'partial', 'unknown_omitted')) DEFAULT 'partial'` (`0014:77`).
   - `cloudflare_oauth_connection_accounts`, `oauth_reconciliation_runs`, and `oauth_reconciliation_issues` do **not** yet exist anywhere in the codebase.
3. **Existing Encryption & Auth Cleanup Baseline (`[VERIFIED FACT]`):**
   - Across `migrations/0001`–`0038`, there are **17 tables (24 encrypted ciphertext+IV column pairs)** in D1 plus **2 KV key prefixes** (`mfa_pending:${auth.userId}` at `auth.ts:1661-1667`, `oauth_exchange:${sha256Hex(exchangeCode)}` at `auth.ts:3261-3267`).
   - `src/worker/services/encryption-rotation.ts:160-598` currently scans only **7 tables (10 pairs)**, omits `project_git_triggers.encrypted_github_token` (`0018:21-22`) and tables 9–17, and swallows query failures via `listRowsSafe()` (`:118-128`).
   - `src/worker/services/auth-cleanup.ts:87-226` prunes `oauth_states` and `user_oauth_states` but omits `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`.

---

## 3. Finding 1 Detailed Evidence — Account Refresh-Lock Schema

### 3.1 Verification of Column Existence and Proposed Step 6 DDL (`PASS`)

- **`[VERIFIED FACT]` Exact `cloudflare_accounts` Refresh-Lock History:**
  - `migrations/0015_broker_hardening.sql:18-19`:
    ```sql
    ALTER TABLE cloudflare_accounts ADD COLUMN refresh_lock_id TEXT;
    ALTER TABLE cloudflare_accounts ADD COLUMN refresh_lock_until TEXT;
    ```
  - `src/worker/d1-bootstrap.ts:4245-4246` mirrors both columns identically via `ensureColumnExists(db, 'cloudflare_accounts', 'refresh_lock_id', 'refresh_lock_id TEXT')` and `ensureColumnExists(db, 'cloudflare_accounts', 'refresh_lock_until', 'refresh_lock_until TEXT')`.
  - No migration between `0016` and `0038` drops, renames, or rebuilds `cloudflare_accounts`.
  - `tests/cbiv-broker-hardening.test.ts:65-68` explicitly asserts both columns exist via `PRAGMA table_info(cloudflare_accounts)`.
- **`[VERIFIED FACT]` Proposed Migration 0039 Step 6 Inspection (`B.0.2:534-568`):**
  - `B.0.2:547-548` adds `refresh_lock_id TEXT` and `refresh_lock_until TEXT` **only** to `cloudflare_oauth_connections`.
  - `B.0.2:556-565` adds 7 columns to `cloudflare_accounts` (`scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `scope_discrepancy_summary_json`) — it does **not** re-add `refresh_lock_id` or `refresh_lock_until`.
  - `B.0.2:567-568` creates `CREATE INDEX IF NOT EXISTS idx_cf_accounts_refresh_lock ON cloudflare_accounts(id, refresh_lock_until);`, which cleanly references the existing `0015` column without colliding with any pre-existing index (`0001:106-107`, `0015:24`, `0017:46`).
- **Schema Verdict for Finding 1:** **`PASS`** (zero duplicate column errors on `cloudflare_accounts`).

### 3.2 Shared Refresh-Lock Code Compatibility & Timeout Verification (`FAIL`)

Despite passing schema DDL checks, inspecting every actual refresh-lock and token-refresh code path against `B.0.2` Section 7 (`:1098-1170`) exposes **four critical/high runtime compatibility blockers**:

1. **`[STATIC DESIGN ANALYSIS]` Shared `<target_table>` SQL Asymmetry Will Fail at Runtime (`HIGH`):**
   - `B.0.2` Section 7 (`:1111-1169`) specifies one parameterized helper `refreshOAuthTokenWithLease()` dispatching dynamically to `<target_table>` = `'cloudflare_oauth_connections'` (when `oauth_connection_id IS NOT NULL`) or `'cloudflare_accounts'` (legacy unlinked direct OAuth rows where `oauth_connection_id IS NULL`), using generic `UPDATE <target_table> SET ...` in Steps 2, 5, 7, and 8.
   - Directly inspecting both tables' schemas (`0001:75-104` + `0014:92-104` + `0017:9-10` vs `0017:12-42` + `B.0.2:534-550`) proves the two tables are **not schema-compatible**:

   | Capability / Field | `cloudflare_oauth_connections` (`0017` + `0039` Step 6) | `cloudflare_accounts` (`0001`–`0038` + `0039` Step 6) | Impact on Shared `<target_table>` SQL |
   | :--- | :--- | :--- | :--- |
   | **`status` `CHECK` values** | `('connected','expired','revoked','disconnected','error')` (`0017:18`) | `('connected','disconnected','error','expired','pending')` (`0001:82`) | Querying/setting `'revoked'` is valid on connections; `SET status = 'revoked'` **aborts** on `cloudflare_accounts`, while `'pending'` exists only on accounts. |
   | **Token & lock columns** | `encrypted_access_token`, `access_token_iv`, `encrypted_refresh_token`, `refresh_token_iv`, `key_version`, `token_expires_at`, `refresh_lock_id`, `refresh_lock_until` | Same 8 columns exist (`0001:86-91`, `0015:18-19`). | Compatible (except SQLite/D1 rejects dynamic table names in prepared SQL anyway — queries must be constructed per branch). |
   | **Scope & capability columns** | `granted_features_json` (`0039`), NO `authorized_features_json`, NO `oauth_scopes`, NO `permissions_json`, NO `granted_capabilities_json` | `authorized_features_json` (`0017:10`), `oauth_scopes` (`0001:92`), `permissions_json` (`0001:94`), `granted_capabilities_json` (`0014:98`), NO `granted_features_json` | Step 7 `UPDATE <target_table> SET granted_features_json = ...` **fails with `no such column`** on `cloudflare_accounts`, and vice versa for `oauth_scopes`/`authorized_features_json`/`permissions_json`. |
   | **Timestamps** | `last_refreshed_at`, `last_synced_at`, **NO `last_verified_at`** (`0017:36-37`) | `last_verified_at`, `last_synced_at`, **NO `last_refreshed_at`** (`0001:95-96`) | Updating `last_refreshed_at` on `cloudflare_accounts` fails with `no such column`. |
   | **Multi-row linkage** | 1 connection (`id`) -> N `cloudflare_accounts` (`WHERE oauth_connection_id = :targetId AND organization_id = :orgId AND status != 'disconnected'`) + N `cloudflare_oauth_connection_accounts` (`WHERE connection_id = :targetId`). | 1 legacy unlinked account (`oauth_connection_id IS NULL`) -> 0 connection rows, 0 active primary junction rows; **must enforce `oauth_connection_id IS NULL`** in lease predicates so a stale caller cannot race a newly promoted connection! | Statement count and fencing predicates in Step 7 `DB.batch()` differ fundamentally between connection-locked and legacy-account-locked execution. |

2. **`[VERIFIED FACT]` Zero Existing Runtime Usage of `refresh_lock_id` / `refresh_lock_until`:**
   - `grep` across `src/` confirms `refresh_lock_id` and `refresh_lock_until` have **0 references** in application code today.
   - `CloudflareAccountRow` (`src/worker/services/credentials.ts:19-68`) does **not** declare `refresh_lock_id`, `refresh_lock_until`, or any of the new provenance columns.
   - `credentials.ts:70` relies exclusively on an isolate-local `inFlightTokenRefreshes = new Map<string, Promise<string>>()`, so `performOAuthTokenRefresh()` (`credentials.ts:118-520`) neither acquires nor checks D1 `refresh_lock_*`.
   - `POST /api/accounts/:id/quick-connect` (`accounts.ts:2753`) and `POST /api/integrations/cloudflare/refresh` (`cloudflare-integrations.ts:2597`) both call `cf.refreshOAuthToken()` unlocked.
3. **`[VERIFIED FACT]` Missing `AbortController` / Timeout in `CloudflareApiClient` (`HIGH`):**
   - `CloudflareApiClient.refreshOAuthToken()` (`src/worker/cloudflare-api.ts:537-579`) invokes `this.fetchFn(CLOUDFLARE_OAUTH_TOKEN_URL, { method: 'POST', headers: ..., body: ... })` with **zero `signal`, zero `AbortController`, and zero `12_000 ms` timeout**.
   - `getOAuthUserInfo()` (`cloudflare-api.ts:581-590`) and `revokeOAuthToken()` (`cloudflare-api.ts:592-617`) likewise pass **no `signal` / timeout** (unlike `getAccountWorkersSubdomain` / `getScriptSubdomain` at `:621-655`, which accept `options?: { signal?: AbortSignal }`).
   - `B.0.2` Section 4.2 (`:1106, 1139`) assumes `UPSTREAM_REFRESH_TIMEOUT_MS = 12_000` is enforced inside `refreshOAuthToken()`; until implemented, a hung Cloudflare token endpoint stalls until Worker wall-time kill while keeping the `45s` lock held.
4. **`[VERIFIED FACT]` Broker Refresh Path Runs Without D1 Lease (`MEDIUM`):**
   - `performOAuthTokenRefresh()` (`credentials.ts:160-235`) handles `connection_origin === 'broker'` accounts with zero D1 CAS lease acquisition (`refresh_lock_*`), relying only on `inFlightTokenRefreshes` per isolate and a post-HTTP `SELECT status` check (`:186-190`). While `B.0.2` focuses on the 3 direct OAuth entrypoints, multi-isolate broker token refresh still uses single-use/rotating broker refreshes unlocked.

---

## 4. Finding 2 Mapping Table and Evidence — Scope Provenance Integrity

### 4.1 Finding 2 Verdict: **`FAIL` — CRITICAL BLOCKER**

Inspecting `migrations/0014_central_broker_integration.sql`, `src/worker/routes/broker.ts`, `src/integrations/cloudflare/oauth/scope-response.ts`, `src/worker/routes/cloudflare-integrations.ts`, and `B.0.2` Step 7 (`F2`–`F4`, `:643-752`) proves **four severe scope provenance integrity defects** across both the proposed Migration 0039 backfill SQL and existing TypeScript runtime normalization helpers.

### 4.2 Evidence of Origin & Current Defects (`[VERIFIED FACT]`)

1. **Where Legacy Tokens Originate:**
   - `migrations/0014_central_broker_integration.sql:77`: `broker_oauth_pending.scope_grant_status TEXT NOT NULL CHECK (scope_grant_status IN ('full', 'partial', 'unknown_omitted')) DEFAULT 'partial'`.
   - `src/integrations/clareos-auth/broker-client.ts:97` and `src/worker/routes/broker.ts:359, 411, 1516, 1821`: Broker integrations write `'full'`, `'partial'`, or `'unknown_omitted'` into `cloudflare_accounts.scope_grant_status` (for rows with `connection_origin = 'broker'`).
   - Direct OAuth (`scope-response.ts:4-10`) emits `'provider_confirmed_full'`, `'provider_confirmed_partial'`, `'omitted_identical_inferred'`, `'explicit_empty_unconfirmed'`, `'invalid_provider_scope'`, `'unknown_unconfirmed'`.
2. **Defect 2A (`CRITICAL`) — `'unknown_omitted'` Is Falsely Fabricated Into `'omitted_identical_inferred'`:**
   - `B.0.2` Step 7 `F2` (`:644-650`): `WHEN 'unknown_omitted' THEN 'omitted_identical_inferred'`.
   - `B.0.2` Step 7 `F2` (`:659`): maps `'omitted_identical_inferred'` -> `scope_response_provenance = 'omitted_inferred'`.
   - `B.0.2` Step 7 `F3` (`:699, 708`): ranks `'omitted_identical_inferred'` = `3`, preserving it onto `cloudflare_oauth_connections` (`scope_response_provenance = 'omitted_inferred'`).
   - **Existing buggy runtime code:** `src/integrations/cloudflare/oauth/scope-response.ts:327-332`:
     ```ts
     if (stored === 'omitted_identical_inferred' || stored === 'unknown_omitted') {
       return { status: 'omitted_identical_inferred', provenance: 'omitted_inferred', isAuthoritative: true };
     }
     ```
     and `src/worker/routes/cloudflare-integrations.ts:349`: `if (status === 'unknown_omitted') return 'omitted_identical_inferred';`.
   - **Why Invalid:** Under RFC 6749 §5.1, `'omitted_identical_inferred'` means the direct OAuth token endpoint omitted `scope` on an **identical grant**. By contrast, `'unknown_omitted'` from the broker (or legacy records lacking `requested_scopes_json` / provider evidence) means the granted scopes were **unknown/unconfirmed**. Treating `'unknown_omitted'` as `'omitted_identical_inferred'` (`isAuthoritative: true`, `provenance: 'omitted_inferred'`) fabricates RFC-6749 provider inference that never occurred.
3. **Defect 2B (`HIGH`) — Legacy `'full'` Is Unmapped and Silently Dropped to `'unknown'` / `'unknown_unconfirmed'`:**
   - `B.0.2` Step 7 `F2` (`:644-670`) has **no `WHEN 'full'` clause** — `ELSE scope_grant_status` leaves `'full'` literally stored in `cloudflare_accounts.scope_grant_status`, while `:656-663` falls through to `ELSE 'unknown'` for `scope_response_provenance`, sets `scope_confirmed_by_provider = 0`, and `:675` (`!= 'provider_confirmed_full'`) sets `needs_user_attention = 1`.
   - `B.0.2` Step 7 `F3` (`:696-705`) has **no `WHEN 'full'` branch** — falls into `ELSE 0`, collapsing `'full'` into `'unknown_unconfirmed'`.
   - **Existing buggy runtime code:** `scope-response.ts:306-352` and `cloudflare-integrations.ts:346-368` likewise omit `'full'`, dropping it into `unknown_unconfirmed` (rank `0`, `isAuthoritative: false`).
4. **Defect 2C (`HIGH`) — Legacy `'partial'` Is Unconditionally Promoted to `'provider_confirmed_partial'` / `'provider_explicit'` (`scope_confirmed_by_provider = 1`) and Broker Accounts Are Not Excluded From `F2`:**
   - `B.0.2` Step 7 `F2` (`:644-688`) executes `UPDATE cloudflare_accounts ... WHERE auth_type = 'oauth'` **without filtering `COALESCE(connection_origin, 'direct') != 'broker'`**, and blindly converts `WHEN 'partial' THEN 'provider_confirmed_partial'` (`:646`), setting `scope_response_provenance = 'provider_explicit'` (`:658`) and **`scope_confirmed_by_provider = 1`** (`:668`).
   - **Existing buggy runtime code:** `scope-response.ts:320-325` (`if (stored === 'provider_confirmed_partial' || stored === 'partial')` -> `provenance: 'provider_explicit'`, `isAuthoritative: true`) and `cloudflare-integrations.ts:348` (`if (status === 'partial') return 'provider_confirmed_partial';`) repeat the exact same provenance falsification!
   - **Why Invalid:** `'partial'` did **not** come from provider-explicit OAuth token responses — it came from broker grants (`0014:77`) or legacy pre-provenance heuristics. Marking `'partial'` as `provider_explicit` and `scope_confirmed_by_provider = 1` violates the audit contract that only actual Cloudflare token-endpoint `scope` confirmation may claim `provider_explicit` / `scope_confirmed_by_provider = 1`. Note also that broker rows in `cloudflare_accounts` (`connection_origin = 'broker'`) still have `auth_type = 'oauth'`, so `F2` rewriting `'partial'`/`'unknown_omitted'` on broker rows overwrites broker statuses too!
5. **Defect 2D (`MEDIUM`) — `NULL` Status & Contradictory JSON/Scope Consistency Gaps in `F2`/`F3`/`F4`:**
   - In `B.0.2` `F2` (`:644-688`), an account with `scope_grant_status IS NULL` keeps `scope_grant_status = NULL` (never normalized to `'unknown_unconfirmed'`), while `scope_response_provenance` becomes `'unknown'`.
   - In `F2` (`:665-670`), if `scope_grant_status = 'provider_confirmed_full'` or `'provider_confirmed_partial'`, `F2` sets `scope_confirmed_by_provider = 1` **even when `granted_scopes_json` is `NULL`, invalid JSON, `'[]'`, or `missing_scopes_json` is non-empty** (whereas `scope-response.ts:307-312` downgrades `provider_confirmed_full` with `missing > 0` to `provider_confirmed_partial`, and `provider_explicit` with `granted_scopes_json = '[]'` contradicts an explicit grant).
   - In `F2` (`:676`), checking `COALESCE(json_valid(granted_scopes_json), 0) = 0` catches `NULL`/malformed JSON, **but does NOT flag `json_type(granted_scopes_json) != 'array'` or `json_array_length(granted_scopes_json) = 0`**, so `granted_scopes_json = '{}'` or `'[]'` on `'provider_confirmed_full'` passes `needs_user_attention = 0`!
   - In `F3` (`:691-719`), when a `cloudflare_oauth_connections` row has **0** matching non-broker linked accounts, the subquery `MIN(...)` returns `NULL`, leaving `scope_grant_status = NULL` while `F4` sets `scope_response_provenance = 'unknown'` and `needs_user_attention = 1`.

### 4.3 Complete Legacy-to-Target Scope Provenance Mapping Table

> **Rule:** Never invent `provider_explicit`, `omitted_inferred`, or `scope_confirmed_by_provider = 1` unless direct provider-explicit OAuth metadata (`granted_scopes_json` valid non-empty JSON array + explicit direct status) proves it. Broker accounts (`connection_origin = 'broker'`) must keep broker semantics untouched by direct-OAuth provenance normalization (or remain strictly `provenance = 'unknown'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = CASE WHEN status='connected' AND scope_grant_status='full' THEN 0 ELSE 1 END` without mutating broker `'full'`/`'partial'`/`'unknown_omitted'` labels on `cloudflare_accounts` until broker provenance is separately modeled).

| Legacy / Stored `scope_grant_status` & Origin | Current `B.0.2` Step 7 (`F2` / `F3`) Behavior (`[PROPOSED DESIGN]`) | Current Runtime Helper (`scope-response.ts:298-353` & `cloudflare-integrations.ts:346-368`) (`[VERIFIED FACT]`) | Required Target Mapping (`[RECOMMENDED CORRECTION]`) | Required `scope_response_provenance` | Required `scope_confirmed_by_provider` | Required `needs_user_attention` (Direct OAuth `connected`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`'full'`** *(legacy broker `0014:77` or legacy `accounts`)* | Unmapped in `F2` (keeps `'full'`, `provenance='unknown'`, `attention=1`); **unmapped in `F3` -> becomes `'unknown_unconfirmed'`** (`rank 0`). | Unmapped -> falls through to **`'unknown_unconfirmed'`** (`provenance: 'unknown'`, `isAuthoritative: false`). | **Broker rows (`connection_origin='broker'`):** exclude from direct-OAuth status rewrite (keep `'full'`). **Direct OAuth legacy `'full'`:** map conservatively to `'unknown_unconfirmed'` (unless direct valid `granted_scopes_json` + `missing='[]'` is recorded only as legacy unconfirmed) **never** `'provider_confirmed_full'`. | `'unknown'` | `0` | `1` *(direct OAuth cannot confirm `'full'` without provider metadata)* |
| **`'partial'`** *(legacy broker `0014:77` or legacy unconfirmed)* | **BUG (`F2`/`F3`):** Converted to `'provider_confirmed_partial'`, **`provenance = 'provider_explicit'`**, **`scope_confirmed_by_provider = 1`**, even on broker rows! | **BUG (`scope-response.ts:320`, `cf-integrations.ts:348`):** Promoted to `'provider_confirmed_partial'` / `'provider_explicit'` (`isAuthoritative: true`). | **Broker rows:** exclude from `F2` status rewrite (keep `'partial'`). **Direct OAuth legacy `'partial'`:** map to **`'unknown_unconfirmed'`** (never `provider_confirmed_partial` unless explicitly verified from provider `scope` response; preserve missing-scope details in `missing_scopes_json` / `scope_discrepancy_summary_json`). | `'unknown'` | `0` | `1` |
| **`'unknown_omitted'`** *(broker `0014:77` or legacy omitted-unknown)* | **CRITICAL BUG (`F2`/`F3`):** Converted to `'omitted_identical_inferred'`, **`provenance = 'omitted_inferred'`**. | **CRITICAL BUG (`scope-response.ts:327`, `cf-integrations.ts:349`):** Promoted to `'omitted_identical_inferred'` / `'omitted_inferred'` (`isAuthoritative: true`). | **Broker rows:** keep `'unknown_omitted'` untouched by `F2`. **Direct OAuth legacy `'unknown_omitted'`:** map to **`'unknown_unconfirmed'`** (`rank 0`). Never map to `'omitted_identical_inferred'`. | `'unknown'` | `0` | `1` |
| **`NULL`** *(pre-0014/0017 legacy rows)* | `F2` keeps `NULL` on `cloudflare_accounts`; `F3` converts `rank 0` -> `'unknown_unconfirmed'` (unless 0 linked accounts -> stays `NULL`). | Maps `NULL` -> `'unknown_unconfirmed'` (`provenance: 'unknown'`, `isAuthoritative: false`). | Normalize `NULL` on direct OAuth accounts & connections (including 0-account connections) to **`'unknown_unconfirmed'`**. | `'unknown'` | `0` | `1` |
| **`'unknown_unconfirmed'`** *(Phase 1F-A)* | Maps to `'unknown_unconfirmed'` (`rank 0`), `provenance = 'unknown'`, `confirmed = 0`, `attention = 1`. | Maps to `'unknown_unconfirmed'`, `provenance: 'unknown'`, `confirmed: false`, `attention: true`. | Keep `'unknown_unconfirmed'`. | `'unknown'` | `0` | `1` |
| **`'explicit_empty_unconfirmed'`** *(Phase 1F-A)* | Keeps `'explicit_empty_unconfirmed'` (`rank 1`), `provenance = 'explicit_empty'`, `confirmed = 0`, `attention = 1`. | Same (`isAuthoritative: true`, fail-closed, `confirmed: false`, `attention: true`). | Keep `'explicit_empty_unconfirmed'`. | `'explicit_empty'` | `0` | `1` |
| **`'invalid_provider_scope'`** *(Phase 1F-A)* | Keeps `'invalid_provider_scope'` (`rank 2`), `provenance = 'provider_invalid'`, `confirmed = 0`, `attention = 1`. | Same (`isAuthoritative: true`, fail-closed, `confirmed: false`, `attention: true`). | Keep `'invalid_provider_scope'`. | `'provider_invalid'` | `0` | `1` |
| **`'omitted_identical_inferred'`** *(Phase 1F-A genuine identical omission)* | Keeps `'omitted_identical_inferred'` (`rank 3`), `provenance = 'omitted_inferred'`, `confirmed = 0`, `attention = 1`. | Same (`provenance: 'omitted_inferred'`, `confirmed: false`, `attention: true`). | Keep `'omitted_identical_inferred'` **only when** `granted_scopes_json` is a valid non-empty array (else downgrade to `'unknown_unconfirmed'`). | `'omitted_inferred'` | `0` | `1` |
| **`'provider_confirmed_partial'`** *(Phase 1F-A explicit token `scope`)* | Keeps status (`rank 4`), sets `confirmed = 1` **without** verifying valid non-empty `granted_scopes_json`. | Keeps status, `provenance: 'provider_explicit'`, `confirmed: true`, `attention: true`. | Keep **only if** `granted_scopes_json` is valid non-empty JSON array; if invalid/`'[]'`, downgrade to `'unknown_unconfirmed'` (`provenance = 'unknown'`, `confirmed = 0`). | `'provider_explicit'` *(if valid non-empty)* else `'unknown'` | `1` *(only if valid non-empty & `status='connected'`)* else `0` | `1` |
| **`'provider_confirmed_full'`** *(Phase 1F-A explicit token `scope`)* | Keeps status (`rank 5`), sets `confirmed = 1` and `attention = 0` **even if** `granted_scopes_json` is `'[]'` or `{}`! | Downgrades to `'provider_confirmed_partial'` if `computedMissing > 0`; sets `attention = true` if missing/extra/rejected > 0. | If `granted_scopes_json` invalid/non-array/`'[]'` -> downgrade to `'unknown_unconfirmed'` (`provenance = 'unknown'`, `confirmed = 0`, `attention = 1`). If `missing_scopes_json` valid & length > 0 -> normalize to `'provider_confirmed_partial'` (`attention = 1`). Otherwise keep `'provider_confirmed_full'`. | `'provider_explicit'` *(only if validated)* | `1` *(only if validated & `status='connected'`)* | `0` *(only if validated, `connected`, & 0 missing/extra/rejected/lost)*; else `1` |

---

## 5. Finding 3 Pending OAuth State Machine and Quarantine Requirements

### 5.1 Finding 3 Verdict: **`FAIL` — CRITICAL BLOCKER**

Inspecting `B.0.2` Step 4 (`:361-505`), `src/worker/routes/accounts.ts:818-847, 2075-2195`, `src/worker/routes/broker.ts:1639-1656, 1737-1748`, `src/worker/services/encryption-rotation.ts`, and `src/worker/services/auth-cleanup.ts` reveals **five critical/high quarantine and pending-state defects**.

### 5.2 Directly Verified Defects (`[VERIFIED FACT]` & `[STATIC DESIGN ANALYSIS]`)

1. **Incomplete Malformed Detection in `B.0.2` Step 4 (`:413`) (`CRITICAL`):**
   - Step 4 quarantines into `oauth_reconciliation_issues` **only** `WHERE json_valid(p.accounts_json) = 0`.
   - Any syntactically valid JSON payload with an invalid structure passes silently into `cloudflare_oauth_pending_new` with **zero** `oauth_reconciliation_issues` rows:
     - `'null'`, `'123'`, `'true'`, `'"bad"'` (`json_valid = 1`, `json_type NOT IN ('array', 'object')`)
     - `'{}'` or `'{"accounts": "not-an-array"}'` or `'{"accounts": {}}'` (`json_type(accounts_json) = 'object'`, missing or non-array `$.accounts`)
     - `'[]'` or `'{"accounts": []}'` *(valid JSON array, but zero selectable accounts — useless/corrupt pending record if unconsumed)*
     - `'{"accounts": [{"name": "missing-id"}]}'` or `[{"id": ""}]` *(elements missing non-empty string `.id`, which `accounts.ts:2189` relies on with `.id.toLowerCase()` -> runtime `TypeError: Cannot read properties of undefined`!)*
     - Object payload with malformed `$.scopeMetadata` (non-object when present, or non-array `requestedScopes` / `missingRequestedScopes` / `extraGrantedScopes` / `rejectedProviderScopes`, or unsupported `scopeMetadata.provenance`).
2. **Step 4 Does NOT Scrub Ciphertexts or Mark Rows Unusable/Quarantined (`CRITICAL`):**
   - Contrast Step 3 (`oauth_states`, `B.0.2:290-325`) with Step 4 (`cloudflare_oauth_pending`, `B.0.2:425-429`):
     - Step 3 scrubs `code_verifier_encrypted = '[QUARANTINED]'`, `code_verifier_iv = ''`, and `consumed_at = CURRENT_TIMESTAMP` on invalid unconsumed `oauth_states` rows.
     - Step 4 copies `p.encrypted_access_token`, `p.access_token_iv`, `p.encrypted_refresh_token`, `p.refresh_token_iv`, and **`p.consumed_at` (`NULL`!)** completely unchanged!
   - Furthermore, `cloudflare_oauth_pending_new` (`B.0.2:361-396`) has **no `quarantined_at` or `quarantine_reason` column**, making quarantined records indistinguishable from legitimate consumed records (`consumed_at IS NOT NULL`) or leaving unconsumed malformed rows **live and selectable** (`consumed_at IS NULL`)!
3. **Fail-Open Runtime Handling & Fabricated Provenance (`accounts.ts` & `broker.ts`) (`CRITICAL`):**
   - `parsePendingAccountsPayload()` (`accounts.ts:818-847`): catches `JSON.parse` exceptions and structural mismatches silently, returning `{ accounts: [], scopeMetadata: null }` with zero error or structural element validation (`accounts.ts:827, 838` casts blindly without checking `typeof item?.id === 'string'`).
   - `GET /api/accounts/oauth/pending/:token` (`accounts.ts:2075-2142`):
     - On a malformed pending payload, returns **HTTP `200 OK`** with `accounts: []` instead of failing closed (`409`/`422`).
     - At `accounts.ts:2104-2107`, whenever `scopeMetadata` is `null` (which is **guaranteed** for malformed payloads AND legacy pre-Phase-1F-A array payloads!), it **fabricates**:
       ```ts
       const scopeGrantStatus = scopeMeta?.scopeGrantStatus ?? 'provider_confirmed_full';
       const scopeResponseProvenance = scopeMeta?.provenance ?? 'provider_explicit';
       const scopeConfirmedByProvider = scopeMeta?.scopeConfirmedByProvider ?? true;
       const needsUserAttention = scopeMeta?.needsUserAttention ?? false;
       ```
       Wait-free falsehood: legacy or corrupt rows are presented to the UI/user as **`provider_confirmed_full`** and **`scopeConfirmedByProvider: true`**!
   - `POST /api/accounts/oauth/confirm` (`accounts.ts:2144-2195`): evaluates `authorizedAccounts.filter((a) => wantedIds.has(a.id.toLowerCase()))` — on malformed items without `.id`, this throws an uncaught `TypeError` (`500`); on empty/unparseable payloads, it merely returns `400` without scrubbing/quarantining the row, and does **not** use `WHERE quarantined_at IS NULL` or read the new Step 4 typed pending columns.
   - `broker.ts:1639-1656, 1737-1748` similarly catches malformed `broker_oauth_pending.accounts_json` silently into `[]` and returns HTTP `200` on `GET /api/accounts/broker/oauth/pending/:token`.
4. **Secret Hygiene in `raw_evidence_json` (`HIGH`):**
   - `B.0.2:409` safely logs only `json_object('consumed_at', p.consumed_at, 'accounts_json_valid', json_valid(p.accounts_json))`. Any expanded structural validation in Step 4 **must strictly preserve this rule**: `oauth_reconciliation_issues.raw_evidence_json` must **never** include `encrypted_access_token`, `access_token_iv`, `encrypted_refresh_token`, `refresh_token_iv`, `token_hash`, `subject_email`, or raw `accounts_json` — only structural diagnostics (`consumed_at`, `json_valid`, `top_level_json_type`, `accounts_field_type`, `accounts_length`, `malformed_reason`).
5. **`[QUARANTINED]` Sentinel & Retention Integration Gaps (`HIGH`):**
   - Current `src/worker/services/encryption-rotation.ts:139-158` checks `if (!ciphertext || !iv) return;` (`verifyAllEncryptedSecrets` / `rotateAllEncryptedSecrets`) — it does **not** yet skip `[QUARANTINED]` (or `[CONSUMED]`/`[REVOKED]`) sentinel ciphertexts! Worse, if `access_token_iv = ''` (empty string) on a quarantined row, `!iv` is falsy-skipped in JS (`if (!ciphertext || !iv)`), hiding a subtle inconsistency if `rotate` re-checks ciphertexts differently or if `access_token_iv` is non-empty. Both `[QUARANTINED]` (`iv = ''`) and explicit status checks must be handled cleanly and consistently in `encryption-rotation.ts` (`B.0.2` Section 8 `:1184` notes sentinel skipping, which is not yet implemented).
   - `auth-cleanup.ts:87-226` has **no** cleanup sweep for expired/consumed/quarantined `cloudflare_oauth_pending` (or `broker_oauth_pending`).

### 5.3 Authoritative Pending OAuth State Machine & Quarantine Specification (`[RECOMMENDED CORRECTION]`)

Every `cloudflare_oauth_pending` row must transition through a closed, non-redeemable terminal state machine:

```text
  [OAuth Callback Inserts Pending Row]
        │  (MUST pass strict schema validation & store typed scope_* + structured accounts_json)
        ▼
  ┌──────────────────────────┐
  │       PENDING (LIVE)     │  consumed_at IS NULL AND quarantined_at IS NULL
  │                          │  AND expires_at > now
  └──────┬──────────┬────────┘
         │          │
         │          ├──(Migration 0039 Step 4 OR runtime validation detects malformed payload)
         │          │         ▼
         │          │   ┌───────────────────────────────────────────────────────────┐
         │          │   │ QUARANTINED (TERMINAL, FAIL-CLOSED)                       │
         │          │   │ • quarantined_at = CURRENT_TIMESTAMP                      │
         │          │   │ • quarantine_reason = '<reason_code>'                     │
         │          │   │ • consumed_at = COALESCE(consumed_at, CURRENT_TIMESTAMP)  │
         │          │   │ • encrypted_access_token = '[QUARANTINED]'                │
         │          │   │ • access_token_iv = ''                                    │
         │          │   │ • encrypted_refresh_token = NULL, refresh_token_iv = NULL │
         │          │   │ • scope_grant_status = 'unknown_unconfirmed'              │
         │          │   │ • scope_response_provenance = 'unknown'                   │
         │          │   │ • scope_confirmed_by_provider = 0, needs_user_attention = 1│
         │          │   │ • Issue logged in oauth_reconciliation_issues (0 secrets) │
         │          │   └────────────────────────────┬──────────────────────────────┘
         │          │                                │ (retention purge after grace period)
         │          │                                ▼
         │          │                         [PURGED by auth-cleanup.ts]
         │          │
         │          ├──(TTL passes without confirmation)──▶ [EXPIRED] ──▶ [PURGED by auth-cleanup.ts]
         │
         └──(POST /api/accounts/oauth/confirm succeeds atomically:
             WHERE ... AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > now)
                    ▼
             ┌─────────────────────────────────────────────┐
             │ CONSUMED (TERMINAL)                         │
             │ • consumed_at = nowIso                      │
             │ • scrubbed ciphertexts recommended on write │
             └──────┬──────────────────────────────────────┘
                    │ (retention purge)
                    ▼
             [PURGED by auth-cleanup.ts]
```

**Exact Required Migration 0039 Step 4 SQL Additions (`[RECOMMENDED CORRECTION]` — design spec only):**
1. Add `quarantined_at TEXT` and `quarantine_reason TEXT` columns (plus `CHECK ((quarantined_at IS NULL AND quarantine_reason IS NULL) OR (quarantined_at IS NOT NULL AND quarantine_reason IS NOT NULL AND consumed_at IS NOT NULL AND encrypted_access_token = '[QUARANTINED]'))`) to `cloudflare_oauth_pending_new`.
2. Define a strict deterministic SQL predicate `is_malformed_pending_payload(p.accounts_json)` covering all structural failures:
   - `json_valid(p.accounts_json) = 0`
   - `OR json_type(p.accounts_json) NOT IN ('array', 'object')`
   - `OR (json_type(p.accounts_json) = 'object' AND json_type(p.accounts_json, '$.accounts') != 'array')`
   - `OR (CASE WHEN json_type(p.accounts_json) = 'array' THEN json_array_length(p.accounts_json) ELSE json_array_length(p.accounts_json, '$.accounts') END) = 0` *(when `p.consumed_at IS NULL` — or even always if empty selection list is invalid, recording distinct reason `'PENDING_EMPTY_ACCOUNTS_ARRAY'`)*
   - `OR EXISTS (SELECT 1 FROM json_each(CASE WHEN json_type(p.accounts_json) = 'array' THEN p.accounts_json ELSE json_extract(p.accounts_json, '$.accounts') END) e WHERE json_type(e.value) != 'object' OR json_type(e.value, '$.id') != 'text' OR LENGTH(TRIM(json_extract(e.value, '$.id'))) = 0)`
   - `OR (json_type(p.accounts_json) = 'object' AND json_type(p.accounts_json, '$.scopeMetadata') IS NOT NULL AND json_type(p.accounts_json, '$.scopeMetadata') != 'object')`.
3. Quarantine every matching row into `oauth_reconciliation_issues` (recording **zero secrets** in `raw_evidence_json`), scrub `encrypted_access_token = '[QUARANTINED]'`, `access_token_iv = ''`, `encrypted_refresh_token = NULL`, `refresh_token_iv = NULL`, set `consumed_at = COALESCE(p.consumed_at, CURRENT_TIMESTAMP)`, `quarantined_at = CURRENT_TIMESTAMP`, `quarantine_reason = ...`, `scope_grant_status = 'unknown_unconfirmed'`, `scope_response_provenance = 'unknown'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`.
4. Add index `idx_cf_oauth_pending_quarantined` or ensure `pendingGuard` filters `consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > ?`.
5. In runtime `accounts.ts` (`GET /pending/:token`, `POST /confirm`) and `broker.ts`: validate strictly via Zod schema; if malformed at runtime, reject with `409`/`422` (`PENDING_OAUTH_PAYLOAD_INVALID`), scrub & set `quarantined_at` (never fall back to `accounts: []` with `200 OK` or `provider_confirmed_full`). When legacy valid array payloads lack `scopeMetadata`, default conservatively to `scopeGrantStatus = 'unknown_unconfirmed'`, `scopeResponseProvenance = 'unknown'`, `scopeConfirmedByProvider = false`, `needsUserAttention = true` (never `provider_confirmed_full`).

---

## 6. Finding 4 Corrected Test Strategy — Reconciler Idempotency Test Correctness

### 6.1 Finding 4 Verdict: **`FAIL` — HIGH TEST SPECIFICATION BLOCKER**

- **`[VERIFIED FACT]` Flawed Test Specification in `B.0.2` Section 9 (`:1198`):**
  > `TC-MIG-03`: Dirty seed covering polymorphic/cross-org `oauth_states`, malformed `cloudflare_oauth_pending.accounts_json`, disconnected primary accounts, `'partial'`/`'unknown_omitted'`, invalid JSON scope arrays, missing/denied `permission_probe_json`, and historical `authorized_account_ids_json` -> **run Steps 1–11 twice consecutively; verify idempotency**, `[QUARANTINED]` states, `workers_read_verified = 0`, `needs_user_attention = 1`, and zero dropped accounts.
- **`[STATIC DESIGN ANALYSIS]` Why Running Steps 1–11 Twice Consecutively deterministically Fails:**
  1. **Step 2 (`B.0.2:197-205`):** Executes `CREATE TABLE _mig0039_expected_counts` and `CREATE TABLE _mig0039_assertions` **without `IF NOT EXISTS`** (required by `scripts/migrate-d1.ts:34-39`), and Step 5 drops them; Steps 3–4 execute `CREATE TABLE oauth_states_new` and `CREATE TABLE cloudflare_oauth_pending_new` without `IF NOT EXISTS`. Any second raw execution re-creates `_mig0039_*` cleanly or collides if interrupted, **and more fatally hits Step 6**:
  2. **Step 6 (`B.0.2:534-565`):** Executes **19 unconditional `ALTER TABLE ... ADD COLUMN` statements** (12 on `cloudflare_oauth_connections` + `connection_label` = 13, and 7 on `cloudflare_accounts` = 20 total `ALTER TABLE ... ADD COLUMN` statements!). SQLite (`ALTER TABLE ADD COLUMN`) has **no `IF NOT EXISTS` syntax** and deterministically aborts with **`SQLITE_ERROR: duplicate column name: scope_grant_status`** on the very first `ALTER TABLE` of a second execution!
  3. **Step 7 (`B.0.2:644-752`) & `_wm_migrations` (`src/runtime/d1-sqlite.ts:279-320`):** The migration runner intentionally records applied migration versions + checksums in `_wm_migrations` so migration DDL (`Steps 1–9`) executes **at most once** per database. Treating Steps 1–9 SQL DDL as a twice-runnable idempotent script contradicts SQLite DDL semantics and the repository's actual migration runner.

### 6.2 Corrected Split Test Strategy (`[RECOMMENDED CORRECTION]`)

Replace `B.0.2` `TC-MIG-03` with two distinct, technically valid test cases:

1. **`TC-MIG-03A` — One-Time Forward DDL & Dirty-Data Rebuild Verification (Steps 1–9 + `_wm_migrations` Guard):**
   - Seed a `0001`–`0038` database with every dirty-state fixture: polymorphic `oauth_states`, cross-org/orphaned targets, non-JSON and structurally malformed `cloudflare_oauth_pending.accounts_json`, disconnected/revoked primary pointers, legacy `'full'`/`'partial'`/`'unknown_omitted'`/`NULL` across both broker and direct OAuth accounts, invalid/empty scope JSON arrays, missing/denied `permission_probe_json`, and multi-account `authorized_account_ids_json`.
   - Execute Migration `0039` (`Steps 1–9`) **once** via the migration runner (`d1-sqlite.ts` / `migrate-d1.ts`).
   - Verify:
     - All dirty rows are transformed/quarantined as specified (`oauth_reconciliation_issues` populated with zero secret fields, quarantined `oauth_states` and `cloudflare_oauth_pending` scrubbed to `[QUARANTINED]` with `consumed_at` and `quarantined_at` set, zero dropped accounts, `workers_read_verified = 0`, `needs_user_attention = 1`).
     - Re-invoking the migration runner against the already-migrated DB skips `0039` via `_wm_migrations` checksum parity (`0` DDL errors, `0` re-executions), while checksum drift fails closed.
     - Negative partial-failure test: simulating failure mid-Step 3/4 before rename leaves `_mig0039_*`/`*_new` visible and fails closed cleanly on retry without `IF NOT EXISTS` masking broken state (`scripts/migrate-d1.ts:33-40`).
2. **`TC-MIG-03B` — Step 10 TypeScript Reconciler Crash/Resume & Consecutive Idempotency + Step 11 Assertions:**
   - Starting from the `0039` migrated dirty database (after Steps 1–9):
     1. **Mid-cursor crash & resume:** Inject a deterministic interruption after batch 1 (`cursor` persisted in `oauth_reconciliation_runs`, `status = 'running'`), resume the reconciler, and confirm it finishes cleanly (`status = 'completed'`) with `processed_connections` and `created_links` exact.
     2. **Consecutive re-execution idempotency:** Run **Step 10 reconciler + Step 11 invariant assertions twice consecutively** (Run 2 and Run 3) against the migrated database.
     3. **Assert:** Zero duplicate `cloudflare_oauth_connection_accounts` rows, zero duplicate `oauth_reconciliation_issues` rows (idempotency via deterministic lookup/existence check before inserting issues), identical `granted_features_json` / `scope_discrepancy_summary_json` / `oauth_reconciliation_runs` aggregates, raw `authorized_account_ids_json` untouched, and `100%` of Step 11 assertions pass on every run.

---

## 7. Cross-Cutting Consistency Results

| Cross-Cutting Area | Status | Verified Facts & Static Design Findings |
| :--- | :--- | :--- |
| **1. Canonical 11-Step Dependency Order (`B.0.2` Section 5)** | **`PASS` (Structure) / `FAIL` (Steps 4 & 7 contents)** | The 11-step sequence (`B.0.2:154-1055`) resolves every `B.0.1` ordering contradiction: Step 1 creates `oauth_reconciliation_runs` & `oauth_reconciliation_issues` before Step 3/4 inserts; Step 2 creates `_mig0039_*` & parent composite unique indexes before Steps 3–4 composite FKs; Steps 3–4 recreate all pre-existing (`idx_oauth_states_hash`, `idx_oauth_states_expires`, `idx_cf_oauth_pending_org`) + new indexes; Step 5 verifies parity via valid `CHECK (ok = 1)` table inserts and drops `_mig0039_*`; Step 6 creates junction + Group B/C columns before Step 7 backfills; Step 8 scrubs disconnected links before `F5`; Step 9 installs triggers after dirty backfill; Steps 10–11 execute post-DDL. Statically passes `scripts/migrate-d1.ts:12-87`. Fails only on the Step 4 & Step 7 defects in Findings 2–3. Note `broker_oauth_pending.scope_grant_status` retains its `0014:77` `CHECK ('full','partial','unknown_omitted')` constraint. |
| **2. Composite Foreign Keys & `ON DELETE NO ACTION`** | **`PASS`** | `oauth_states.organization_id` (`0001:111`) and `cloudflare_oauth_pending.organization_id` (`0013:32`) are `NOT NULL`. Composite `ON DELETE SET NULL` fails in SQLite. `B.0.2` correctly specifies `ON DELETE NO ACTION` on `(organization_id, target_account_id)` and `(organization_id, target_connection_id)` paired with Step 2 unique indexes (`idx_cf_accounts_org_id`, `idx_cf_oauth_conn_org_id`) and Step 9.1 `BEFORE DELETE` triggers (`trg_cf_accounts_clear_oauth_targets_delete`, `trg_cf_oauth_conn_clear_targets_and_ptr_delete`) nullifying only the target ID column. |
| **3. Trigger Acyclicity** | **`PASS`** | Verified statically across `B.0.2:844-1044`: `AFTER` triggers on `cloudflare_oauth_connection_accounts` write only `cloudflare_accounts.oauth_connection_id` (using `IS NOT` guards); `BEFORE` triggers on `cloudflare_accounts` (`9.4`) are strictly read-only `RAISE(ABORT)` assertions; `BEFORE DELETE ON cloudflare_oauth_connections` clears targets + sets `cloudflare_accounts.status = 'disconnected'` (firing no `UPDATE OF oauth_connection_id` trigger) and updates primary junction rows (`AFTER UPDATE` then safely clears `oauth_connection_id = NULL`); `trg_cf_oauth_conn_accts_sync_primary_delete` includes `AND EXISTS (SELECT 1 FROM cloudflare_accounts a WHERE a.id = OLD.cloudflare_account_id)` to avoid writing into a deleted row during `ON DELETE CASCADE`. |
| **4. 11 Application Code Paths vs 0039 Triggers** | **`FAIL` (Unrefactored Caller Code)** | Directly verified all 11 paths (`B.0.2:97-111`) against current source: **(1)** `accounts.ts:234-251` writes `targetAccountId` into `oauth_states.target_connection_id` (`CHECK` aborts); **(2–3)** `accounts.ts:1014, 1184` & `cloudflare-integrations.ts:1881, 1918, 2159, 2210` mutate `oauth_connection_id` directly (`BEFORE` triggers abort!), `:1676-1687` overwrites same `subject_id`, `:2098-2125` disconnects accounts leaving `oauth_connection_id` non-null; **(4)** `quick-connect` (`accounts.ts:2574, 2625, 2753, 3120`) writes `target_connection_id` on OAuth, clears `oauth_connection_id = NULL` on API token replacement (aborts!), and runs unlocked refresh; **(5–6)** `POST /token` (`accounts.ts:455`), `bulk-import` (`:612`), `PATCH /:id` (`:3338`), and broker conversion (`broker.ts:307`) write `oauth_connection_id = NULL` directly (abort on primary-linked rows!); **(7)** `POST /api/accounts/:id/select-connection` does not exist yet; **(8–9)** `/disconnect` (`accounts.ts:3611`, `cloudflare-integrations.ts:2945-2959`) & `/revoke` (`:3077-3091`) keep `oauth_connection_id` populated; **(10)** `DELETE /api/accounts/:id` (`accounts.ts:3691-3703`) revokes `encrypted_access_token` upstream without checking sibling junction links; **(11)** `DELETE FROM users` has zero routes and `organizations.owner_user_id` is `ON DELETE RESTRICT`, so non-owner user cascades work cleanly via `9.1`. |
| **5. 17-Table (24-Pair) Encryption Inventory & Fail-Closed Gaps** | **`FAIL` (Current Code) / `PASS` (B.0.2 Inventory)** | Verified all **17 D1 tables / 24 pairs** in `migrations/0001`–`0038`: (1) `users.mfa_secret_encrypted` (`0001:12`), (2) `cloudflare_accounts` x3 (`0001:84,86,88`), (3) `oauth_states.code_verifier_encrypted` (`0001:114`), (4) `worker_bindings.encrypted_value` (`0001:206`), (5) `worker_proxy_mappings` x2 (`0004:4`, `0007:1`), (6) `project_git_triggers` x2 (`0004:19`, `0018:21-22` `encrypted_github_token`+`github_token_iv`), (7) `alert_webhooks.encrypted_signing_secret` (`0004:84`), (8) `user_oauth_states.code_verifier_encrypted` (`0005:135`), (9) `cloudflare_oauth_pending` x2 (`0013:35,37`), (10) `broker_installations` x4 (`0014:16,19`, `0015:6,8`), (11) `broker_oauth_states` x2 (`0014:37,39`), (12) `broker_oauth_pending` x2 (`0014:78,80`), (13) `cloudflare_oauth_connections` x2 (`0017:28,30`), (14) `cloudflare_turnstile_configs.encrypted_secret_key` (`0020:4,7-9`, **PK `organization_id`**, no `id`), (15) `ai_provider_credentials.encrypted_secret` (`0021:12-14`), (16) `project_build_runners.encrypted_auth_token` (`0022:35-37`), (17) `application_installation_secrets.encrypted_value` (`0036:90-92`, protected by `trg_app_install_secrets_validate_update` at `0037:219-232`). Plus 2 KV keys (`auth.ts:1661-1667, 3261-3267`). Current `encryption-rotation.ts:118-598` covers only 7 tables (10 pairs) and catches SQL errors fail-open via `listRowsSafe()`, allowing `retireLegacyD1AutoKey()` (`:544-598`) to retire legacy keys during partial DB errors! Sentinel skipping for `[QUARANTINED]`/`[CONSUMED]`/`[REVOKED]` is also missing. |
| **6. Auth Cleanup & Token Hygiene** | **`FAIL` (Current Code)** | `src/worker/services/auth-cleanup.ts:87-226` omits `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`. `idx_cf_oauth_pending_cleanup` (`B.0.2:502`) and `idx_broker_oauth_pending_cleanup` (`B.0.2:569`) exist in design, but runtime cleanup jobs are not yet implemented. |
| **7. RBAC, UI & Bootstrap Parity** | **`FAIL` (Current Code)** | `select-connection` and admin-gated sibling-connection visibility (`hasMinRole(auth.role, 'org_admin')`, `hasDelegatedAccessLevel(auth, ['admin'])`) do not exist in `src/worker/routes/` or UI (`AccountsView.tsx`, `CloudflareOAuthPanel.tsx`). `CloudflareOAuthPanel.tsx` does not display `scopeResponseProvenance`, `scopeConfirmedByProvider`, or discrepancy attention UI. `d1-bootstrap.ts:4-43` still has 38 `REQUIRED_MIGRATIONS` and lacks 0039 parity. |

---

## 8. Critical, High, Medium, and Low Findings

### Critical Findings

- **`[CRIT-01]` Provenance Distortion of `'unknown_omitted'` (`Finding 2`):**
  Both `B.0.2` Step 7 (`F2` `:647`, `F3` `:699,708`) and existing runtime code (`scope-response.ts:327-332`, `cloudflare-integrations.ts:349`) map `'unknown_omitted'` to `'omitted_identical_inferred'` (`provenance = 'omitted_inferred'`, `isAuthoritative = true`), fabricating RFC-6749 identical-grant confirmation for grants whose scope was genuinely unknown/omitted.
- **`[CRIT-02]` Incomplete Pending OAuth Quarantine Detection & Unscrubbed Live Tokens (`Finding 3`):**
  `B.0.2` Step 4 (`:413`) only checks `json_valid(p.accounts_json) = 0`, letting structurally malformed valid JSON (`'null'`, `'{}'`, `'[]'`, `{"accounts":"bad"}`, objects missing `id`) migrate without `oauth_reconciliation_issues`; leaves `encrypted_access_token`, `encrypted_refresh_token`, IVs, and `consumed_at = NULL` live; and omits `quarantined_at` / `quarantine_reason`.
- **`[CRIT-03]` Fail-Open Pending OAuth API Endpoints & Fabricated `provider_confirmed_full` (`Finding 3`):**
  `accounts.ts:818-847, 2075-2195` swallows malformed `accounts_json` into `accounts: []`, serves `200 OK` on `GET /api/accounts/oauth/pending/:token`, fabricates `scopeGrantStatus: 'provider_confirmed_full'`, `scopeResponseProvenance: 'provider_explicit'`, `scopeConfirmedByProvider: true`, `needsUserAttention: false` when `scopeMetadata` is `null`, and risks uncaught `TypeError` in `POST /confirm` on non-string `.id`.

### High Findings

- **`[HIGH-01]` Shared `<target_table>` Schema Asymmetry in `B.0.2` Section 7 (`Finding 1`):**
  `refreshOAuthTokenWithLease()` (`B.0.2:1111-1169`) assumes identical `UPDATE <target_table>` columns and `'revoked'` status across `cloudflare_oauth_connections` and `cloudflare_accounts`, whereas `cloudflare_accounts` lacks `granted_features_json`, `last_refreshed_at`, and `'revoked'` in its `status` `CHECK`, while `cloudflare_oauth_connections` lacks `authorized_features_json`, `oauth_scopes`, `permissions_json`, and `last_verified_at`.
- **`[HIGH-02]` Missing Upstream Timeout (`AbortController`) in `CloudflareApiClient.refreshOAuthToken()` (`Finding 1`):**
  `src/worker/cloudflare-api.ts:537-579` has zero `AbortController` / `12_000 ms` timeout (as do `getOAuthUserInfo` `:581` and `revokeOAuthToken` `:592`), preventing enforcement of the `45s` refresh lease timing budget (`B.0.2:1106, 1126-1127`).
- **`[HIGH-03]` Unmapped Legacy `'full'` Downgraded & Legacy Broker `'partial'` Falsely Promoted (`Finding 2`):**
  `B.0.2` `F2`/`F3` and `scope-response.ts:306-352` / `cloudflare-integrations.ts:346-368` drop `'full'` into `ELSE` -> `'unknown_unconfirmed'`, fail to exclude `connection_origin = 'broker'` from `F2`, and blindly promote `'partial'` to `'provider_confirmed_partial'` / `'provider_explicit'` (`scope_confirmed_by_provider = 1`).
- **`[HIGH-04]` Invalid `TC-MIG-03` Reconciler Idempotency Test Spec (`Finding 4`):**
  `B.0.2:1198` specifies running Migration 0039 Steps 1–11 twice consecutively, which is impossible on Steps 1–9 DDL (`_mig0039_*` without `IF NOT EXISTS` and 20 `ALTER TABLE ... ADD COLUMN` calls fail with `duplicate column name`).
- **`[HIGH-05]` 11 Application Write Paths & Fail-Open 7/17 Encryption Rotation (`Cross-Cutting`):**
  All 11 existing OAuth/token/broker/disconnect/revoke/delete routes abort or leave broken primary pointers under `0039` triggers (`Section 7 #4`), and `encryption-rotation.ts:118-598` scans only 7/17 tables fail-open (`listRowsSafe()`), risking premature key retirement and skipping `[QUARANTINED]`/`[CONSUMED]`/`[REVOKED]` handling.

### Medium Findings

- **`[MED-01]` `F2`/`F3`/`F4` JSON-Shape, Empty-Array & `NULL` Contradictions (`Finding 2`):**
  `F2` (`:652-688`) leaves `scope_grant_status = NULL` when previously `NULL`, accepts non-array JSON (`'{}'`) or `'[]'` in `granted_scopes_json` as `scope_confirmed_by_provider = 1` / `needs_user_attention = 0`, and does not normalize `provider_confirmed_full` with `missing_scopes_json.length > 0` to `provider_confirmed_partial`. `F3` (`:691-719`) leaves 0-account connections with `scope_grant_status = NULL`.
- **`[MED-02]` Unlocked Broker Refresh & Missing Auth Cleanup Cron (`Finding 1`, `Cross-Cutting`):**
  Broker token refresh (`credentials.ts:160-235`) lacks a D1 CAS lease, and `auth-cleanup.ts` lacks bounded cleanup for `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`.
- **`[MED-03]` Unchecked `raw_evidence_json` Sanitization Guard & `broker.ts` Fail-Open Pending Parsing (`Finding 3`):**
  `broker.ts:1639-1656, 1737-1748` silently coerces malformed `broker_oauth_pending.accounts_json` to `[]` (`200 OK`); quarantine tooling must formally enforce a secret-free allowlist on `raw_evidence_json`.

### Low Findings

- **`[LOW-01]` Missing UI Visibility & Provenance Warnings (`Cross-Cutting`):**
  `CloudflareOAuthPanel.tsx` and `AccountsView.tsx` do not yet render `scopeResponseProvenance`, `scopeConfirmedByProvider`, `needsUserAttention`, multi-connection sibling lists, or primary-connection selection controls.

---

## 9. Exact Implementation Prerequisites

Before Phase 1F-B implementation approval may be requested or `migrations/0039_*.sql` authored, **all** items below must be finalized and signed off:

### Track A — Design Specification Fixes Required Before Approval (`B.0.3` / `B.0.2.1` Addendum)

1. **Fix `B.0.2` Section 7 (`Finding 1`):** Split `<target_table>` writes inside `refreshOAuthTokenWithLease()` into two explicit branch-typed SQL Builders (`cloudflare_oauth_connections` vs unlinked `cloudflare_accounts` with `oauth_connection_id IS NULL`), mapping table-specific status (`'revoked'` vs `'disconnected'`/`'error'`/`'expired'`), feature columns (`granted_features_json` vs `authorized_features_json`), and timestamps (`last_refreshed_at` vs `last_verified_at`). Document `AbortController` additions on `CloudflareApiClient.refreshOAuthToken`, `getOAuthUserInfo`, and `revokeOAuthToken`.
2. **Fix `B.0.2` Step 7 `F2`–`F4` SQL (`Finding 2`):**
   - Exclude `connection_origin = 'broker'` from direct-OAuth status rewriting in `F2` (and preserve `0014:77` `broker_oauth_pending` constraints).
   - Map legacy direct `'unknown_omitted'`, `'partial'`, `'full'`, and `NULL` conservatively to `'unknown_unconfirmed'` / `provenance = 'unknown'` / `scope_confirmed_by_provider = 0` / `needs_user_attention = 1` (never `'omitted_identical_inferred'` or `'provider_confirmed_partial'`).
   - Require valid non-empty JSON array `granted_scopes_json` before setting `scope_confirmed_by_provider = 1` or `needs_user_attention = 0`, downgrade `provider_confirmed_full` with `missing_scopes_json` > 0 to `provider_confirmed_partial`, and default 0-account `cloudflare_oauth_connections` in `F3` to `'unknown_unconfirmed'`.
3. **Fix `B.0.2` Step 4 SQL & Pending State Machine (`Finding 3`):**
   - Add `quarantined_at TEXT` and `quarantine_reason TEXT` + `CHECK` constraint to `cloudflare_oauth_pending_new`.
   - Expand Step 4 malformed detection to cover non-object/non-array top-level JSON, missing/non-array `$.accounts`, empty `accounts`, account entries missing non-empty string `.id`, and malformed `$.scopeMetadata`.
   - On malformed rows, scrub `encrypted_access_token = '[QUARANTINED]'`, `access_token_iv = ''`, `encrypted_refresh_token = NULL`, `refresh_token_iv = NULL`, set `consumed_at = COALESCE(p.consumed_at, CURRENT_TIMESTAMP)`, `quarantined_at = CURRENT_TIMESTAMP`, force `unknown_unconfirmed`/`unknown`/`0`/`1`, and enforce a strict secret-free `raw_evidence_json` allowlist.
4. **Fix `B.0.2` `TC-MIG-03` Test Spec (`Finding 4`):** Split into `TC-MIG-03A` (one-time Steps 1–9 DDL + `_wm_migrations` skip/checksum fail-closed + mid-rebuild failure check) and `TC-MIG-03B` (Step 10 crash/resume + twice-consecutive Step 10 & Step 11 idempotency).

### Track B — Code & Test Prerequisites Required During Phase 1F-B Execution

5. **Runtime Provenance Alignment:** Fix `scope-response.ts:306-352` (`normalizeStoredScopeGrantStatus`) and `cloudflare-integrations.ts:346-368` (`normalizeScopeGrantStatusForCompare`) to stop mapping `'unknown_omitted'` -> `'omitted_identical_inferred'`, stop promoting `'partial'` -> `'provider_confirmed_partial'`, and stop dropping `'full'`.
6. **Fail-Closed Pending OAuth Routes & Schemas:** Refactor `parsePendingAccountsPayload()`, `GET /api/accounts/oauth/pending/:token`, `POST /api/accounts/oauth/confirm` (`accounts.ts:818-847, 2075-2456`), and `broker.ts:1639-1748` to validate strictly, quarantine/scrub malformed rows, return `409`/`422` (never `200 OK` with `accounts: []`), and default missing legacy `scopeMetadata` to `unknown_unconfirmed` / `unknown` / `scopeConfirmedByProvider: false` / `needsUserAttention: true`.
7. **HTTP Timeouts & Shared Refresh Lease:** Implement `AbortController` timeouts (`12s` refresh/exchange, `5s` userinfo, `8s` revoke) in `cloudflare-api.ts:537-617`, add new columns to `CloudflareAccountRow` (`credentials.ts:19-68`), and refactor all 3 direct OAuth refresh paths (`resolveAccountToken`, `/integrations/cloudflare/refresh`, `/accounts/:id/quick-connect`) onto the table-branched `refreshOAuthTokenWithLease()`.
8. **All 11 Caller Paths + `select-connection` + RBAC:** Refactor all 10 existing write/delete/disconnect/revoke paths onto the 6-step junction-first lifecycle; add sibling-link check before upstream revoke on `DELETE /api/accounts/:id`; implement `POST /api/accounts/:id/select-connection` and admin-only sibling visibility (`org_admin`/`super_admin` + `hasDelegatedAccessLevel(auth, ['admin'])`).
9. **17-Table Fail-Closed Encryption & Cleanup Cron:** Update `encryption-rotation.ts` to scan all 17 D1 tables (24 pairs) via `listRowsStrict`, skip `[QUARANTINED]`/`[CONSUMED]`/`[REVOKED]` sentinels safely, handle `cloudflare_turnstile_configs` PK (`organization_id`) and `application_installation_secrets` trigger guards (`0037:219-232`); add bounded cleanup in `auth-cleanup.ts` for `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`.
10. **Migration + Bootstrap Parity & Cutover Suite:** Draft `migrations/0039_*.sql` (only after Track A sign-off), bump `REQUIRED_MIGRATIONS` to `39` + mirror 0039 in `d1-bootstrap.ts`, implement Step 10 resumable TS reconciler + Step 11 invariant checks, and pass every test in corrected `Section 9` (`TC-MIG-01..03B`, `TC-ISO-01..02`, `TC-PRI-01..04`, `TC-LCK-01..05`, `TC-RBAC-01`, `TC-ENC-01`, `TC-CLN-01`).

---

## 10. Final Recommendation

- **Recommendation:** **DO NOT APPROVE Phase 1F-B implementation or Migration 0039 execution yet (`FAIL` — Blocker Gate Active).**
- **Rationale:** Although **Finding 1** confirms `cloudflare_accounts.refresh_lock_id` and `refresh_lock_until` already exist cleanly (`0015:18-19`) and Step 6's `idx_cf_accounts_refresh_lock` avoids duplicate columns, **Findings 2, 3, and 4** plus **`HIGH-01` / `HIGH-02` / `HIGH-05`** expose unresolved correctness and security blockers in both `PHASE_1F_B0_2_MIGRATION_0039_FINAL_DESIGN_AUDIT.md` and current runtime helpers (`scope-response.ts`, `cloudflare-integrations.ts`, `accounts.ts`, `cloudflare-api.ts`, `encryption-rotation.ts`).
- **Immediate Next Gate:** Require a targeted **Design Blocker Remediation Addendum (`Phase 1F-B.0.4` / `B.0.2` errata)** resolving Track A items `1`–`4` (`<target_table>` branch typing + `AbortController` timeouts, provenance rules for `'unknown_omitted'`/`'full'`/`'partial'`/`NULL`/JSON validation + broker exclusion, full Step 4 malformed pending detection + `[QUARANTINED]` scrubbing + `quarantined_at` schema, and split `TC-MIG-03A`/`TC-MIG-03B`). Once that addendum passes verification, Phase 1F-B implementation approval may be granted.
