# Phase 1F-B.0.2 — Migration 0039 Final Design Consistency Audit

> **Document Classification:** STRICTLY READ-ONLY DESIGN AUDIT — **NOT EXECUTED / NOT IMPLEMENTED**  
> **Audited & Reconciled Targets:** `PHASE_1F_B0_1_MIGRATION_0039_DESIGN_CORRECTIONS.md` (primary) and `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md` (baseline)  
> **Scope & Repository Boundary:** ClareOS Main Application Repository (`migrations/0001`–`0038`, `src/worker/*`, `src/integrations/cloudflare/oauth/*`, `src/runtime/d1-sqlite.ts`, `scripts/migrate-d1.ts`, `wrangler.toml`)  
> **Mutation Guard:** Zero application source files, existing SQL migrations (`migrations/0001`–`0038`), `src/worker/d1-bootstrap.ts`, configs, or CI/CD workflows were modified; `migrations/0039_*.sql` was **not** created; zero SQL statements were executed; zero local, staging, or production databases were queried or mutated; nothing was deployed; and no external `ClareOS Auth` or `ClareOS API` repositories were accessed.

---

## Epistemic Labeling Legend

- **`[VERIFIED FACT]`**: Directly observed in repository files, exact line numbers, DDL, or read-only directory/text inspection in the current audit window.
- **`[STATIC DESIGN ANALYSIS]`**: Deterministic SQLite/D1 constraint, trigger-firing order, index-preservation, and concurrency behavior derived strictly by static inspection without executing proposed SQL.
- **`[PROPOSED DESIGN]`**: Reconciled, authoritative Migration 0039 DDL, primary connection lifecycle, and D1 CAS refresh lease specification (**design only — not executed / not implemented**).
- **`[UNVERIFIED ASSUMPTION]`**: Operational, upstream Cloudflare OAuth provider, or runtime D1 premise requiring execution verification during Phase 1F-B staging/local testing.

---

## 1. Executive Summary

- **`[VERIFIED FACT]`**: `PHASE_1F_B0_1_MIGRATION_0039_DESIGN_CORRECTIONS.md` resolved the six architectural defects (`F-01`–`F-06`) and three product decisions from `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md`, establishing the core architecture (preserving `cloudflare_accounts` + its 24 downstream foreign keys across 21 tables, adding `cloudflare_oauth_connection_accounts`, rebuilding `oauth_states` and `cloudflare_oauth_pending` with composite `ON DELETE NO ACTION` FKs + selective `BEFORE DELETE` nullification, acyclic one-way primary-pointer sync triggers, mandatory resumable reconciliation, and 17-table fail-closed encryption rotation).
- **`[VERIFIED FACT]`**: However, final consistency auditing of `PHASE_1F_B0_1_MIGRATION_0039_DESIGN_CORRECTIONS.md` uncovered **three structural specification contradictions** plus **five secondary internal consistency omissions**:
  1. **Finding 1 — Migration Ordering & SQLite Execution Contradictions:** `B.0.1` Section 6 created `oauth_reconciliation_runs` and `oauth_reconciliation_issues` in Step 4 *after* Step 3 rebuilds wrote quarantine rows into `oauth_reconciliation_issues`; `B.0.1` Section 10.1 ran `F1`–`F2` before `D_copy`; `B.0.1` Section 7 omitted Group B/C `ALTER TABLE` DDL, full `cloudflare_oauth_connection_accounts` DDL, `trg_cf_oauth_conn_accts_validate_*`, `scope_discrepancy_summary_json` on connections/accounts, and pre-existing index recreations (`idx_oauth_states_hash`, `idx_oauth_states_expires`, `idx_cf_oauth_pending_org`), and cited `RAISE(ABORT)` outside a trigger body for row-count parity checks (invalid top-level SQLite syntax).
  2. **Finding 2 — Primary Pointer Insertion/Promotion Contract & Caller Audit:** Under `trg_cf_accounts_oauth_ptr_insert` and `trg_cf_accounts_oauth_ptr_update`, inserting a new `cloudflare_accounts` row with `oauth_connection_id IS NOT NULL` or directly mutating `oauth_connection_id` without a backing active `is_primary_for_account = 1` junction row immediately aborts. Exhaustive source audit proves `/api/integrations/cloudflare/callback`, `/api/accounts/oauth/callback`, `/api/accounts/oauth/confirm`, `/api/accounts/:id/quick-connect`, API-token conversions, broker conversions, and `/disconnect`/`/revoke` routes will fail or diverge unless refactored onto the explicit 6-step insertion/promotion sequence.
  3. **Finding 3 — Refresh Lease Renewal & Timing Semantics:** `B.0.1` Section 8 left open whether lease extension was a continuous background timer vs deterministic checkpoint gating, omitted a worst-case end-to-end timing budget proving `LOCK_TTL_SECONDS = 45` covers upstream + probe + D1 commit, and needed an explicit statement that **exactly-once upstream `/oauth2/token` refresh is NOT guaranteed**.
- **`[PROPOSED DESIGN]`**: All three findings and all secondary DDL/index/RBAC/encryption/cleanup omissions are fully reconciled into **one authoritative 11-step migration sequence (Section 5)**, **one authoritative primary connection lifecycle (Section 6)**, **one authoritative refresh lease lifecycle (Section 7)**, and a **Cross-Section Consistency Matrix (Section 8)**.
- **Final Audit Verdict Preview:** **`PASS` (Design Specification Complete & Internally Consistent for Phase 1F-B Implementation)** — subject strictly to executing the Phase 1F-B code prerequisites and passing all tests in **Section 9** before cutover.

---

## 2. Finding 1 Correction

### 2.1 Verified Contradictions Across `B.0.1` Sections 5, 6, 7, 10, 14, and 16

1. **Reconciliation Tables Created Too Late (`[VERIFIED FACT]`):**
   - `B.0.1` Section 6 Step 3 (`ContentOffset=46080:9-10`) rebuilds `oauth_states` and `cloudflare_oauth_pending` and writes cross-org/malformed anomalies to `oauth_reconciliation_issues`, **before** Step 4 (`:11`) creates `oauth_reconciliation_runs` and `oauth_reconciliation_issues`.
   - Meanwhile `B.0.1` Section 7 (`ContentOffset=46080:38-63`) already placed `oauth_reconciliation_runs` and `oauth_reconciliation_issues` in `-- 2.` *before* `-- 3.` `oauth_states_new`, directly contradicting Section 6.
2. **Stale Ordering in Section 10.1 (`[VERIFIED FACT]`):**
   - `B.0.1` Section 10.1 (`:413-417`) orders Group F as `F1 -> F2 -> D_copy -> F3-F4 -> F5`, mixing account backfills (`F1`–`F2`) before the `oauth_states`/`cloudflare_oauth_pending` rebuilds (`D_copy`), whereas Sections 6 and 7 run all table rebuilds before `F1`–`F5`.
3. **Staging Cleanup Placement (`[VERIFIED FACT]`):**
   - `B.0.1` Section 6 (`:11`) drops `_mig0039_expected_counts` inside Step 4 (junction creation) instead of strictly inside the post-rebuild parity & FK validation step (Step 5).
4. **Incomplete Section 7 DDL & Dropped Pre-Existing Indexes (`[VERIFIED FACT]` & `[STATIC DESIGN ANALYSIS]`):**
   - `B.0.1` Section 7 omits Group B/C `ALTER TABLE` statements, omits full `CREATE TABLE cloudflare_oauth_connection_accounts` DDL (`:140-144`), omits Group F SQL, omits `trg_cf_oauth_conn_accts_validate_insert/update` (from `B.0` Group G3), and omits `scope_discrepancy_summary_json` on `cloudflare_oauth_connections` and `cloudflare_accounts` despite Section 6 (`:5-6`) and `F-02` (`:152`) specifying it.
   - `oauth_states` currently owns **`idx_oauth_states_hash`** (`migrations/0001_initial.sql:123`) and **`idx_oauth_states_expires`** (`migrations/0008_auth_retention_indexes.sql:19-20`). `cloudflare_oauth_pending` currently owns **`idx_cf_oauth_pending_org`** (`migrations/0013_platform_integrations.sql:49`). Executing `DROP TABLE oauth_states` / `DROP TABLE cloudflare_oauth_pending` destroys every index on those tables. `B.0.1` Section 7 (`:137`) explicitly mentions only `(expires_at, consumed_at)`, risking accidental loss of `idx_oauth_states_hash`, `idx_oauth_states_expires`, and `idx_cf_oauth_pending_org`.
5. **Invalid Top-Level `RAISE(ABORT)` Syntax Note (`[STATIC DESIGN ANALYSIS]`):**
   - `B.0.1` Section 7 (`:97`) states `-- Verify exact row count parity (ABORT via RAISE if mismatch)`. In SQLite, `RAISE(ABORT, ...)` is syntactically valid **only inside a trigger body** (`CREATE TRIGGER ... BEGIN ... END`). Emitting `SELECT CASE WHEN ... THEN RAISE(ABORT, ...) END;` as a top-level migration statement fails SQLite compilation. Top-level fail-closed parity assertions must insert into a `_mig0039_assertions` table enforcing `ok INTEGER NOT NULL CHECK (ok = 1)`.
6. **`scripts/migrate-d1.ts` & Rollback Clarity (`[VERIFIED FACT]` & `[STATIC DESIGN ANALYSIS]`):**
   - `scripts/migrate-d1.ts:33-85` permits `DROP TABLE _mig0039_*` when created in the same migration file (`:63-73`), forbids `IF NOT EXISTS` on `_new` and `_mig0039_*` tables (`:33-40`), forbids `INSERT OR IGNORE INTO *_new` (`:42-49`), forbids `PRAGMA foreign_keys = OFF` (`:29-31`), and requires full `*_new` create-copy-drop-rename blocks (`:74-83`).
   - Once `DROP TABLE oauth_states` and `DROP TABLE cloudflare_oauth_pending` commit in Steps 3–4 (strictly *after* parity checks pass), Tier 1 rollback (Phase 1F-A.9 app rollback) remains zero-downtime because all original columns on `oauth_states`, `cloudflare_oauth_pending`, `cloudflare_accounts`, and `cloudflare_oauth_connections` remain intact, while schema teardown uses Tier 2 forward corrective migration (`0040_*.sql`), never `DROP COLUMN` or `DROP TABLE`.

### 2.2 Reconciled 11-Step Dependency Order (Reconciling Sections 5, 6, 7, 10, 14, and 16)

| Canonical Step | Phase / Objects Created or Executed | Strict Prerequisite Satisfied |
| :--- | :--- | :--- |
| **Step 1** | Create `oauth_reconciliation_runs` & `oauth_reconciliation_issues` | Exists *before* Step 3/Step 4 copy-time quarantine inserts (`INSERT INTO oauth_reconciliation_issues`). |
| **Step 2** | Create `_mig0039_expected_counts` & `_mig0039_assertions` (`CHECK (ok = 1)`) **+ prerequisite parent composite unique indexes** (`idx_cf_accounts_org_id`, `idx_cf_oauth_conn_org_id`) | Captures exact pre-rebuild row counts *and* ensures parent composite `(organization_id, id)` unique indexes exist before Step 3 & Step 4 composite FKs! |
| **Step 3** | Rebuild `oauth_states` via `oauth_states_new` | Logs polymorphic/cross-org/orphan anomalies into Step 1's `oauth_reconciliation_issues`, asserts parity via `_mig0039_assertions`, drops `oauth_states`, renames, recreates **all 4 indexes** (`idx_oauth_states_hash`, `idx_oauth_states_expires`, `idx_oauth_states_target_conn`, `idx_oauth_states_target_acct`). |
| **Step 4** | Rebuild `cloudflare_oauth_pending` via `cloudflare_oauth_pending_new` | Extracts `accounts_json.scopeMetadata`, logs malformed JSON into `oauth_reconciliation_issues`, asserts parity via `_mig0039_assertions`, drops `cloudflare_oauth_pending`, renames, recreates **all 4 indexes** (`idx_cf_oauth_pending_org`, `idx_cf_oauth_pending_cleanup`, `idx_cf_oauth_pending_target_acct`, `idx_cf_oauth_pending_target_conn`). |
| **Step 5** | Validate row-count parity, zero invalid composite/parent references, and clean `PRAGMA foreign_key_check` / SQL FK assertions; **`DROP TABLE _mig0039_expected_counts; DROP TABLE _mig0039_assertions;`** | Both `_mig0039_*` ephemeral tables are verified and dropped strictly *after* Steps 3–4 parity/FK assertions succeed (`scripts/migrate-d1.ts:63-73`). |
| **Step 6** | Create `cloudflare_oauth_connection_accounts` + all 4 junction indexes (`idx_cf_oauth_conn_accts_org_conn`, `_org_acct`, `_org_cf_id`, partial unique `_primary_acct`) **+ Group B/C additive columns & indexes** on `cloudflare_oauth_connections`, `cloudflare_accounts`, and `broker_oauth_pending` | Every column referenced by Step 7 (`scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `granted_features_json`, `scope_discrepancy_summary_json`, `refresh_lock_*`, `connection_label`) exists before Step 7 reads or writes it. |
| **Step 7** | Execute deterministic scrub & status/provenance/scope backfills (`F1`–`F4`) | Scrubs invalid/cross-org/broker/api-token `oauth_connection_id` (`F1`), normalizes `cloudflare_accounts` (`F2`), conservatively aggregates `cloudflare_oauth_connections` (`F3`–`F4`), with zero triggers installed yet. |
| **Step 8** | Materialize primary junction relationships (`F5`) | Inserts `is_primary_for_account = 1` rows in `cloudflare_oauth_connection_accounts` with `workers_read_verified` strictly gated by `permission_probe_json`. |
| **Step 9** | Install validation, acyclic synchronization, and selective cleanup triggers (`Group G`) | Installed strictly *after* Steps 7–8 sanitize legacy data and materialize junction links so every trigger invariant holds from first statement onward. |
| **Step 10** | Execute mandatory resumable historical reconciliation (`oauth_reconciliation_runs` TS cutover reconciler) | Runs after schema + triggers + `d1-bootstrap.ts` parity deploy; backfills secondary `authorized_account_ids_json` links (`is_primary_for_account = 0`), unions multi-account discrepancies, and recalculates `granted_features_json`. |
| **Step 11** | Validate all cutover invariants (SQL invariant assertions + zero leftover `_mig*`/`_new` + zero `PRAGMA foreign_key_check` + `17/17` encryption table scan) | Mandatory final cutover gate before live multi-connection / CAS refresh traffic. |

---

## 3. Finding 2 Correction

### 3.1 Why Direct `INSERT` / `UPDATE` of `cloudflare_accounts.oauth_connection_id` Fails Under Migration 0039 (`[STATIC DESIGN ANALYSIS]`)

1. `trg_cf_accounts_oauth_ptr_insert` (`BEFORE INSERT ON cloudflare_accounts`) and `trg_cf_accounts_oauth_ptr_update` (`BEFORE UPDATE OF oauth_connection_id, auth_type, connection_origin, organization_id ON cloudflare_accounts`) execute **`RAISE(ABORT, 'oauth_connection_id requires an active primary junction link')`** whenever `NEW.oauth_connection_id IS NOT NULL` and no row exists in `cloudflare_oauth_connection_accounts` with `connection_id = NEW.oauth_connection_id`, `cloudflare_account_id = NEW.id`, `is_primary_for_account = 1`, and `link_status NOT IN ('disconnected', 'revoked', 'superseded')`.
2. Conversely, `cloudflare_oauth_connection_accounts` declares `FOREIGN KEY (organization_id, cloudflare_account_id) REFERENCES cloudflare_accounts(organization_id, id) ON DELETE CASCADE` and `trg_cf_oauth_conn_accts_validate_insert` requires the parent `cloudflare_accounts` row to exist first.
3. Similarly, setting `cloudflare_accounts.oauth_connection_id = NULL` directly on an existing row while an `is_primary_for_account = 1` junction row still exists executes **`RAISE(ABORT, 'Cannot clear oauth_connection_id while a primary junction link exists')`**.
4. **Consequence:** A newly created `cloudflare_accounts` row **MUST** be inserted with `oauth_connection_id = NULL` first, and any demotion or primary switch **MUST** mutate `cloudflare_oauth_connection_accounts` first (letting its `AFTER` triggers sync `cloudflare_accounts.oauth_connection_id`).

### 3.2 Authoritative 6-Step Primary Insertion & Promotion Contract (`[PROPOSED DESIGN]`)

Inside a single atomic `env.DB.batch([...])` (with `pendingGuard` / `state` / lock predicates where applicable):

1. **Insert or Update `cloudflare_accounts` Without Setting a New `oauth_connection_id` Directly:**
   - New account: `INSERT INTO cloudflare_accounts (..., oauth_connection_id, ...) VALUES (..., NULL, ...)` (passes `trg_cf_accounts_oauth_ptr_insert` because zero primary junction rows exist).
   - Existing account: `UPDATE cloudflare_accounts SET account_name = ..., status = ..., ... WHERE id = :acctId AND organization_id = :orgId` — **do NOT write `oauth_connection_id = :newConnId` and do NOT write `oauth_connection_id = NULL` while an active primary link exists** (unless the prior primary junction row was already demoted first).
2. **Create or Resolve `cloudflare_oauth_connections`:**
   - Insert or update the authenticated user's `(organization_id, user_id)` `cloudflare_oauth_connections` row (gated by `WHERE EXISTS (pendingGuard)` when invoked from `/api/accounts/oauth/confirm`).
3. **Upsert the Target Link in `cloudflare_oauth_connection_accounts` (`is_primary_for_account = 0` Initially):**
   - Insert `(connection_id, cloudflare_account_id, ...)` with `is_primary_for_account = 0, link_status = :initialLinkStatus` (or upsert metadata when the link already exists, preserving its current `is_primary_for_account` until Step 4).
4. **Explicitly Demote Any Prior Primary Link, Then Promote Intended Primary (When Account Should Point to `:newConnId`):**
   - **Demote first:** `UPDATE cloudflare_oauth_connection_accounts SET is_primary_for_account = 0, link_status = CASE WHEN link_status IN ('disconnected','revoked','superseded') THEN link_status ELSE 'active' END, updated_at = :now WHERE organization_id = :orgId AND cloudflare_account_id = :acctId AND connection_id != :newConnId AND is_primary_for_account = 1` (preserves sibling Connection A as an active standby secondary link, or sets `'superseded'` when switching away from OAuth to `api_token` / `broker`). Partial unique index `idx_cf_oauth_conn_accts_primary_acct` requires this statement strictly *before* promotion.
   - **Promote target:** `UPDATE cloudflare_oauth_connection_accounts SET is_primary_for_account = 1, link_status = :activeOrNonTerminalStatus, updated_at = :now WHERE organization_id = :orgId AND connection_id = :newConnId AND cloudflare_account_id = :acctId AND link_status NOT IN ('disconnected', 'revoked', 'superseded')`. (Note: omit Step 4's promotion if an operator opted to add Connection B strictly as a non-primary secondary connection while preserving existing primary Connection A.)
5. **Trigger-Driven Synchronization of `cloudflare_accounts.oauth_connection_id`:**
   - `trg_cf_oauth_conn_accts_sync_primary_insert` / `trg_cf_oauth_conn_accts_sync_primary_update` (`AFTER` triggers on `cloudflare_oauth_connection_accounts`) automatically write `cloudflare_accounts.oauth_connection_id = :newConnId` (or `NULL` on unreplaced demotion).
6. **Validate Final Invariant & Batch Outcome:**
   - Check every `batchResults[i].meta.changes` for gated statements (`pendingGuard`, CAS lock, or promotion target `changes === 1`) and ensure final `cloudflare_accounts.oauth_connection_id` equals `:newConnId` (or `NULL` when disconnected/token/broker).

### 3.3 Exhaustive Application Path-by-Path Audit Against Migration 0039

| Application Path & Verified Source | Current Pre-0039 Behavior (`[VERIFIED FACT]`) | Exact Behavior Under `0039` Triggers Without Code Update (`[STATIC DESIGN ANALYSIS]`) | Required Phase 1F-B Refactoring (`[PROPOSED DESIGN]`) |
| :--- | :--- | :--- | :--- |
| **1. `GET /api/accounts/oauth/callback`** (`accounts.ts:234-255, 994-1340, 1343-2070`) | `createOAuthAuthorizationFlow` (`:238, 251`) writes `targetAccountId` into `oauth_states.target_connection_id`. `prepareOAuthCloudflareAccountMutation` inserts without `oauth_connection_id` (`:1096-1125, 1296-1338`) and updates existing rows with `oauth_connection_id = NULL` (`:1014, 1184`). | **ABORTS on state insert & existing primary account reauth:** `CHECK (NOT (flow_source = 'accounts' AND target_connection_id IS NOT NULL))` rejects `createOAuthAuthorizationFlow`; updating an existing primary-linked OAuth account with `oauth_connection_id = NULL` triggers `trg_cf_accounts_oauth_ptr_update` abort. | Write `oauth_states.target_account_id` (`flow_source = 'accounts'`). Under Decision 2 (`selectAccounts = 0`), create `cloudflare_oauth_connections` and run the 6-step insertion/promotion sequence (demoting any prior primary link before updating account metadata). |
| **2. `POST /api/accounts/oauth/confirm`** (`accounts.ts:2144-2456`) | Consumes `cloudflare_oauth_pending` with `pendingGuard` (`:2321-2335`) and runs `prepareOAuthCloudflareAccountMutation`, setting `oauth_connection_id = NULL` on existing rows and omitting `cloudflare_oauth_connections`. | **ABORTS on existing primary-linked accounts** (`:1014, 1184` clear `oauth_connection_id = NULL` while primary link exists) and leaves multi-account grants without a shared connection lock. | Under Decision 2, insert 1 `cloudflare_oauth_connections` row (`WHERE EXISTS (pendingGuard)`), run the 6-step sequence per chosen account inside the batch, write typed pending columns + `accounts_json.scopeMetadata` in callback, and verify `consumeChanges === 1`. |
| **3. `GET /api/integrations/cloudflare/callback`** (`cloudflare-integrations.ts:1659-2306`) | New accounts insert directly with `oauth_connection_id = connectionId` (`:1918, 1932, 2210, 2231`); existing accounts update `oauth_connection_id = connectionId` (`:1881, 1900, 2159, 2187`); `:1676-1687` overwrites same `subject_id`; `:2098-2125` disconnects omitted accounts leaving `oauth_connection_id` set. | **BREAKS IMMEDIATELY on every new AND existing account:** `trg_cf_accounts_oauth_ptr_insert` rejects new inserts (`no primary junction link`); `trg_cf_accounts_oauth_ptr_update` rejects existing updates unless this exact `connectionId` was already primary; omitted accounts keep stale `is_primary_for_account = 1` + `oauth_connection_id`. | Remove `:1676-1687` implicit `subject_id` reuse; apply 6-step sequence for all authorized accounts; for unconsented previously linked accounts (`:2098-2125`), demote junction links (`is_primary_for_account = 0, link_status = 'disconnected'`) so `AFTER UPDATE` clears `oauth_connection_id = NULL` safely; persist all Group B/C provenance columns. |
| **4. `POST /api/accounts/:id/quick-connect`** (`accounts.ts:2525-3232`) | `mode = 'oauth'` (`:2574, 3120`) writes `oauth_states.target_connection_id`; replacement `apiToken` (`:2625`) writes `oauth_connection_id = NULL` directly; silent refresh (`:2739-3115`) runs unlocked `cf.refreshOAuthToken` (`:2753`) and filters `status != 'disconnected'`. | `mode = 'oauth'` **ABORTS** on `oauth_states` `CHECK`; replacement `apiToken` **ABORTS** (`trg_cf_accounts_oauth_ptr_update`) on any primary-linked OAuth account; unlocked refresh races across isolates and misses junction sync. | Fix `createOAuthAuthorizationFlow` to write `target_account_id`; demote prior primary junction row (`link_status = 'superseded', is_primary_for_account = 0`) *before* `apiToken` update in `DB.batch()`; route OAuth silent refresh through `refreshOAuthTokenWithLease()`. |
| **5. API-Token Create / Convert / Patch** (`accounts.ts:448-536, 608-660, 3331-3380`) | `POST /api/accounts/token` (`:455`), `POST /api/accounts/bulk-import` (`:612`), and `PATCH /api/accounts/:id` (`:3338`) write `auth_type = 'api_token', oauth_connection_id = NULL` on existing rows. New `INSERT`s omit `oauth_connection_id`. | New `INSERT`s succeed (`NULL`); **ALL 3 `UPDATE` paths ABORT** when converting a primary-linked OAuth account (`trg_cf_accounts_oauth_ptr_update`). | Before updating `cloudflare_accounts` to `api_token`, execute `UPDATE cloudflare_oauth_connection_accounts SET is_primary_for_account = 0, link_status = 'superseded', updated_at = ? WHERE organization_id = ? AND cloudflare_account_id = ? AND is_primary_for_account = 1` in the same `DB.batch()` (`AFTER UPDATE` clears `oauth_connection_id = NULL`). |
| **6. Broker Conversion** (`broker.ts:300-380`) | New broker account `INSERT` omits `oauth_connection_id`. Existing account `UPDATE` (`:305-307`) sets `connection_origin = 'broker', oauth_connection_id = NULL` directly. | New `INSERT` succeeds; **converting an existing primary-linked direct OAuth account ABORTS** (`trg_cf_accounts_oauth_ptr_update`). | Demote existing primary junction link (`is_primary_for_account = 0, link_status = 'superseded'`) in `DB.batch()` *before* updating `cloudflare_accounts` to `connection_origin = 'broker'`. |
| **7. `POST /api/accounts/:id/select-connection`** *(new Decision 3 endpoint)* | Does not yet exist. | Direct write to `cloudflare_accounts.oauth_connection_id` without junction update aborts. | Enforce `requireVerifiedEmail('sensitive')` + `requirePermission('accounts.write')` + `hasMinRole(auth.role, 'org_admin')` + `hasDelegatedAccessLevel(auth, ['admin'])`; verify target `(orgId, connectionId)` is `status = 'connected'` and `link_status != 'revoked'`; in `DB.batch()`: (1) demote prior primary link (`is_primary_for_account = 0`), (2) promote target link (`is_primary_for_account = 1, link_status = 'active'`, firing `AFTER UPDATE` to sync `oauth_connection_id`), (3) sync account metadata/tokens without re-triggering pointer mismatch; emit audit event. |
| **8. Disconnect Paths** (`accounts.ts:3505-3675`; `cloudflare-integrations.ts:2909-2990`) | `POST /api/accounts/:id/disconnect` keeps `oauth_connection_id` populated (`:3611`) and counts siblings via `cloudflare_accounts` (`:3532-3540`). `POST /api/integrations/cloudflare/disconnect` sets `status = 'disconnected'` leaving `oauth_connection_id` intact (`:2945-2959`). | Both violate Decision 1 and leave `is_primary_for_account = 1` pointing to a `'disconnected'` connection/account; querying only `cloudflare_accounts.oauth_connection_id` misses active secondary sibling links. | Demote affected primary/connection junction rows (`is_primary_for_account = 0, link_status = 'disconnected', disconnected_at = ?`), letting `AFTER UPDATE` clear `oauth_connection_id = NULL`; check active sibling links in `cloudflare_oauth_connection_accounts` before disconnecting shared `cloudflare_oauth_connections`; preserve sibling Connection B links untouched. |
| **9. Revoke Path** (`cloudflare-integrations.ts:2993-3127`) | `POST /api/integrations/cloudflare/revoke` revokes upstream, marks connection `'revoked'`, and sets `cloudflare_accounts.status = 'disconnected'` leaving `oauth_connection_id` intact (`:3077-3091`). | Leaves `is_primary_for_account = 1` on a revoked connection and keeps `cloudflare_accounts.oauth_connection_id` populated (Decision 1 violation). | In `DB.batch()`: update `cloudflare_oauth_connections` (`status = 'revoked'`), update `cloudflare_accounts` (`status = 'disconnected'`, scrubbing tokens without prematurely zeroing `oauth_connection_id`), and set `cloudflare_oauth_connection_accounts` (`is_primary_for_account = 0, link_status = 'revoked', revoked_at = ?`) so `AFTER UPDATE` clears `oauth_connection_id = NULL`. |
| **10. Delete Paths** (`accounts.ts:3677-3721`; connection delete) | `DELETE /api/accounts/:id` revokes `row.encrypted_access_token` upstream (`:3691-3703`) **with zero sibling-link checks** before `DELETE FROM cloudflare_accounts`. | Upstream revoke can silently kill a shared multi-account connection token used by sibling accounts! On SQL delete, `trg_cf_accounts_clear_oauth_targets_delete` nulls `target_account_id`, junction rows `ON DELETE CASCADE`, and `trg_cf_oauth_conn_accts_sync_primary_delete`'s `EXISTS` guard prevents re-entering the deleted account. | Check active sibling junction links (plus legacy `cloudflare_accounts`) on `row.oauth_connection_id` before calling `cf.revokeOAuthToken` (skipping upstream revoke if shared); connection delete triggers `trg_cf_oauth_conn_clear_targets_and_ptr_delete` 2-step scrub cleanly. |
| **11. `DELETE FROM users` Cascade** (`0001:100`; `0017:15`; `d1-bootstrap.ts:108`) | `grep` confirms zero `DELETE FROM users` routes in `src/worker/`; `organizations.owner_user_id` is `ON DELETE RESTRICT`; `cloudflare_oauth_connections.user_id`, `oauth_states.user_id`, and `cloudflare_oauth_pending.user_id` are `ON DELETE CASCADE`. | Deleting a non-owner user cascades `cloudflare_oauth_connections`, firing `trg_cf_oauth_conn_clear_targets_and_ptr_delete` (nulling `target_connection_id`, marking primary accounts `disconnected`, setting junction `is_primary_for_account = 0, link_status = 'revoked'` -> `AFTER UPDATE` nulls `oauth_connection_id = NULL`), preserving `cloudflare_accounts` and all 21 downstream tables with zero `NOT NULL` errors. | Verify in `TC-PRI-03` (`DELETE FROM users WHERE id = ownerA`). |

---

## 4. Finding 3 Correction

### 4.1 Conditional Synchronous Lease Extension vs Periodic Heartbeat (`[PROPOSED DESIGN]`)

- **Clarification:** Refresh lease renewal in `refreshOAuthTokenWithLease()` is a **conditional synchronous D1 `UPDATE` (`extendRefreshLease()`) executed ONLY when `remainingTtlMs < 15_000` (`LEASE_RENEWAL_THRESHOLD_MS = 15_000`) at two deterministic checkpoints** — **(A) pre-probe** (before optional `quick-connect` account verification calls) and **(B) pre-commit** (immediately before Step 7 fenced `DB.batch()`).
- **Explicit Exclusion:** It is **NOT** a continuous periodic background timer or heartbeat (`setInterval` / `waitUntil` keep-alive loop). Cloudflare Worker isolates are request-scoped without independent multi-threaded lock-renewal daemons, and deterministic synchronous checkpoints eliminate orphaned background timers and guarantee exact pre-commit TTL margins.

### 4.2 Authoritative Timing Budget & Contention Math (`[STATIC DESIGN ANALYSIS]` & `[PROPOSED DESIGN]`)

| Parameter | Authoritative Value | Timing Proof & Operational Purpose |
| :--- | :--- | :--- |
| **`LOCK_TTL_SECONDS`** | `45` (`45_000 ms`) | Single-attempt upstream budget (`12_000 ms`) + optional probe (`6_000 ms`) + encryption/D1 overhead (`< 2_000 ms`) = `<= 20_000 ms` worst-case non-stalled execution, leaving `>= 25_000 ms` headroom (`> 2x`) inside a `45s` lease while bounding dead-isolate crash recovery to `45s`. |
| **`UPSTREAM_REFRESH_TIMEOUT_MS`** | `12_000` (`12s`) | Enforced via `AbortController` inside `CloudflareApiClient.refreshOAuthToken()` (`cloudflare-api.ts:537-579`). **Zero automatic HTTP retries** inside a lease so a timed-out `POST /oauth2/token` cannot double-spend a rotating single-use refresh token. (Sibling timeouts: `exchangeOAuthCode` `12_000 ms`, `getOAuthUserInfo` `5_000 ms`, `revokeOAuthToken` `8_000 ms`.) |
| **`OPTIONAL_PROBE_TIMEOUT_MS`** | `6_000` (`6s`) | Passed via `{ signal }` to `listWorkerScripts()` / `getAccountWorkersSubdomain()` (`cloudflare-api.ts:621-650`) during `quick-connect` refresh. |
| **`LEASE_RENEWAL_THRESHOLD_MS`** | `15_000` (`15s`) | Checked synchronously at **Checkpoint A** (pre-probe) and **Checkpoint B** (pre-Step 7 commit). When `lockUntilMs - Date.now() < 15_000`, `extendRefreshLease()` extends `refresh_lock_until` to `now + 45s` (`+45_000 ms`). Thus entering the `6s` probe guarantees `>= 15_000 ms` remaining (`>= 9s` after probe timeout), and entering Step 7 `DB.batch()` guarantees **`>= 15_000 ms` remaining** before `refresh_lock_until <= :commitNowIso`. |
| **`WAIT_MAX_MS`** | `10_000` (`10s`) | Waiters losing Step 2 CAS (`changes === 0`) poll D1 via `[120, 220, 350, 500, 750, 1000]` ms + `0..50 ms` jitter up to `10_000 ms`. Covers typical 1–2s upstream refreshes so normal concurrent requests return the winner's token; prevents request-pileup timeouts across 45s deadlocks; throws retryable `409 OAUTH_REFRESH_IN_PROGRESS` if `10s` expires while another holder's lock stays valid (`refresh_lock_until > now`), or immediately retries Step 2 CAS if expired. |
| **`PROACTIVE_REFRESH_WINDOW_MS`** | `120_000` (`120s`) | Lockless fast path returns cached valid tokens when `token_expires_at - now > 120s`. |

### 4.3 Explicit No-2PC / Upstream Guarantee Warning (`[STATIC DESIGN ANALYSIS]` & `[UNVERIFIED ASSUMPTION]`)

> **CRITICAL GUARANTEE BOUNDARY:** **Exactly-once upstream `/oauth2/token` refresh is NOT guaranteed.** Because Cloudflare OAuth (`dash.cloudflare.com/oauth2/token`) and Cloudflare D1 do not participate in a distributed two-phase commit (2PC), a single-use rotating refresh token redeemed by Cloudflare immediately before a `12s` response timeout (`AbortError`), an isolate OOM/CPU kill, or a lost/expired lease prior to Step 7 D1 commit will be invalidated upstream while ClareOS preserves the pre-refresh encrypted ciphertexts. On the next refresh attempt, Cloudflare deterministically rejects the invalidated token (`400 invalid_grant`), and ClareOS cleanly transitions the connection and linked accounts to `'expired'` for interactive reauthorization.

### 4.4 Failure, Renewal-Loss, Stall, Crash, and Rotation-Loss Scenarios (`[PROPOSED DESIGN]`)

| # | Scenario | Token Ciphertexts | Connection / Account / Junction State | Lock & Caller Outcome |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Upstream `400`/`401`/`403` (`invalid_grant`, revoked grant)** | Preserve existing ciphertexts (diagnostic audit only; blocked by status) | Fenced `DB.batch()` sets `status = 'expired'`, `link_status = 'expired'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1` | Clears lock in final statement -> returns `401` (reauth required). |
| **2** | **Upstream `429`/`5xx`, `AbortError` (`> 12s`), or socket/DNS error** | **Preserve** existing `encrypted_access_token`, `encrypted_refresh_token`, `token_expires_at`, `key_version` | Ambiguous upstream rotation: fenced `DB.batch()` sets `status = 'error'`, `link_status = 'error'`, `needs_user_attention = 1`, audits `cloudflare_integration.refresh_ambiguous_failure` | Clears lock in final statement -> returns `502`/`504`; **zero auto-retry** inside lock. |
| **3** | **`scopeResolution.failClosed === true` (Phase 1F-A.4)** | **Preserve** existing ciphertexts & expiry; never store rejected replacement tokens | Fenced `DB.batch()` sets `status = 'error'`, `link_status = 'error'`, active scopes/features `[]`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`, stores discrepancy | Clears lock in final statement -> returns `422 INVALID_REFRESH_SCOPE`. |
| **4** | **`extendRefreshLease()` returns `changes === 0` at Checkpoint A or B** | **Zero writes** across all tables | Untouched (another isolate stole expired lease or connection was revoked/disconnected) | Immediately aborts without Step 7 commit -> returns `409 OAUTH_REFRESH_LEASE_LOST`; `finally` no-op. |
| **5** | **Stalled holder wakes past `+45s` TTL (lease stolen) or concurrent `/disconnect`/`/revoke`** | Winner's tokens or cleared disconnected state stay 100% intact | Every statement in Step 7 checks `refresh_lock_id = :lockId AND refresh_lock_until > :commitNowIso AND status NOT IN ('revoked','disconnected')`; final statement returns `changes === 0` | Zero rows mutated across accounts, junction, and connection -> returns `409` / conflict error. |
| **6** | **Isolate crash / OOM / CPU wall-time exceeded mid-flight** | Pre-crash ciphertexts untouched | Untouched; if crash occurred after upstream token rotation, next isolate receives `invalid_grant` (Scenario 1) | `refresh_lock_until` auto-expires at `+45s`; next isolate acquires CAS via `refresh_lock_until <= :nowIso`. |

---

## 5. One Authoritative Migration Execution Sequence

> **UNEXECUTED SPECIFICATION (`[PROPOSED DESIGN]`):** This 11-step sequence is the single authoritative specification for future `migrations/0039_*.sql` and Phase 1F-B cutover, superseding `B.0` Section 6/11 and `B.0.1` Sections 6/7/10.1. Verified statically against `scripts/migrate-d1.ts:12-87` (zero `TRUNCATE`, zero `DROP COLUMN`, zero `PRAGMA foreign_keys = OFF`, zero `IF NOT EXISTS` on `*_new`/`_mig0039_*`, strict `INSERT INTO *_new`, and `_mig0039_*` created/dropped cleanly in the same file).

```sql
-- ============================================================================
-- [DESIGN ONLY - NOT EXECUTED]
-- Authoritative Migration 0039 Canonical 11-Step Sequence
-- ============================================================================

-- ----------------------------------------------------------------------------
-- STEP 1: Create reconciliation tracking & issue tables (before rebuild copy!)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS oauth_reconciliation_runs (
  id TEXT PRIMARY KEY,
  run_type TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
  cursor TEXT,
  processed_connections INTEGER NOT NULL DEFAULT 0,
  created_links INTEGER NOT NULL DEFAULT 0,
  repaired_links INTEGER NOT NULL DEFAULT 0,
  issues_recorded INTEGER NOT NULL DEFAULT 0,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  error_message TEXT
);

CREATE TABLE IF NOT EXISTS oauth_reconciliation_issues (
  id TEXT PRIMARY KEY,
  run_id TEXT REFERENCES oauth_reconciliation_runs(id) ON DELETE CASCADE,
  organization_id TEXT,
  source_table TEXT NOT NULL,
  source_id TEXT NOT NULL,
  cf_account_id TEXT,
  issue_code TEXT NOT NULL,
  raw_evidence_json TEXT NOT NULL,
  resolution_status TEXT NOT NULL CHECK (resolution_status IN ('open', 'resolved', 'ignored')) DEFAULT 'open',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_recon_issues_org_status
  ON oauth_reconciliation_issues(organization_id, resolution_status, created_at DESC);

-- ----------------------------------------------------------------------------
-- STEP 2: Create migration staging/count/assertion tables + prerequisite parent
--         composite unique indexes required before Steps 3-4 composite FKs
-- ----------------------------------------------------------------------------
CREATE TABLE _mig0039_expected_counts (
  table_name TEXT PRIMARY KEY,
  row_count INTEGER NOT NULL
);

CREATE TABLE _mig0039_assertions (
  check_name TEXT PRIMARY KEY,
  ok INTEGER NOT NULL CHECK (ok = 1)
);

INSERT INTO _mig0039_expected_counts (table_name, row_count)
  SELECT 'oauth_states', COUNT(*) FROM oauth_states;
INSERT INTO _mig0039_expected_counts (table_name, row_count)
  SELECT 'cloudflare_oauth_pending', COUNT(*) FROM cloudflare_oauth_pending;

CREATE UNIQUE INDEX IF NOT EXISTS idx_cf_accounts_org_id
  ON cloudflare_accounts(organization_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cf_oauth_conn_org_id
  ON cloudflare_oauth_connections(organization_id, id);

-- ----------------------------------------------------------------------------
-- STEP 3: Rebuild oauth_states (composite FKs ON DELETE NO ACTION + all 4 indexes)
-- ----------------------------------------------------------------------------
CREATE TABLE oauth_states_new (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  state_hash TEXT NOT NULL UNIQUE,
  code_verifier_encrypted TEXT NOT NULL,
  code_verifier_iv TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  scopes TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  flow_source TEXT NOT NULL DEFAULT 'accounts' CHECK (flow_source IN ('accounts', 'integrations')),
  requested_features_json TEXT NOT NULL DEFAULT '[]',
  select_accounts INTEGER NOT NULL DEFAULT 0,
  response_mode TEXT NOT NULL DEFAULT 'popup',
  target_connection_id TEXT,
  target_account_id TEXT,
  CHECK (NOT (flow_source = 'accounts' AND target_connection_id IS NOT NULL)),
  CHECK (NOT (flow_source = 'integrations' AND target_account_id IS NOT NULL)),
  FOREIGN KEY (organization_id, target_account_id)
    REFERENCES cloudflare_accounts(organization_id, id) ON DELETE NO ACTION,
  FOREIGN KEY (organization_id, target_connection_id)
    REFERENCES cloudflare_oauth_connections(organization_id, id) ON DELETE NO ACTION
);

-- Quarantine invalid / cross-org / orphaned legacy target_connection_id rows in Step 1's table
INSERT INTO oauth_reconciliation_issues (
  id, run_id, organization_id, source_table, source_id, cf_account_id, issue_code, raw_evidence_json, resolution_status, created_at
)
SELECT
  lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' || substr('89ab', abs(random()) % 4 + 1, 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
  NULL,
  s.organization_id,
  'oauth_states',
  s.id,
  NULL,
  CASE
    WHEN s.flow_source = 'accounts' THEN 'OAUTH_STATE_INVALID_LEGACY_TARGET_ACCOUNT'
    ELSE 'OAUTH_STATE_INVALID_TARGET_CONNECTION'
  END,
  json_object('flow_source', s.flow_source, 'target_connection_id', s.target_connection_id, 'consumed_at', s.consumed_at),
  'open',
  COALESCE(s.created_at, CURRENT_TIMESTAMP)
FROM oauth_states s
WHERE s.target_connection_id IS NOT NULL
  AND (
    (s.flow_source = 'accounts' AND NOT EXISTS (
      SELECT 1 FROM cloudflare_accounts a
       WHERE a.id = s.target_connection_id AND a.organization_id = s.organization_id
    ))
    OR
    (s.flow_source = 'integrations' AND NOT EXISTS (
      SELECT 1 FROM cloudflare_oauth_connections c
       WHERE c.id = s.target_connection_id AND c.organization_id = s.organization_id
    ))
  );

-- Strict non-IGNORE copy: split polymorphic legacy target_connection_id & fail-close invalid unconsumed rows
INSERT INTO oauth_states_new (
  id, organization_id, user_id, state_hash, code_verifier_encrypted, code_verifier_iv,
  redirect_uri, scopes, expires_at, consumed_at, created_at,
  flow_source, requested_features_json, select_accounts, response_mode,
  target_connection_id, target_account_id
)
SELECT
  s.id,
  s.organization_id,
  s.user_id,
  s.state_hash,
  CASE
    WHEN s.consumed_at IS NULL AND s.target_connection_id IS NOT NULL AND (
      (s.flow_source = 'accounts' AND NOT EXISTS (
        SELECT 1 FROM cloudflare_accounts a WHERE a.id = s.target_connection_id AND a.organization_id = s.organization_id
      ))
      OR (s.flow_source = 'integrations' AND NOT EXISTS (
        SELECT 1 FROM cloudflare_oauth_connections c WHERE c.id = s.target_connection_id AND c.organization_id = s.organization_id
      ))
    ) THEN '[QUARANTINED]'
    ELSE s.code_verifier_encrypted
  END,
  CASE
    WHEN s.consumed_at IS NULL AND s.target_connection_id IS NOT NULL AND (
      (s.flow_source = 'accounts' AND NOT EXISTS (
        SELECT 1 FROM cloudflare_accounts a WHERE a.id = s.target_connection_id AND a.organization_id = s.organization_id
      ))
      OR (s.flow_source = 'integrations' AND NOT EXISTS (
        SELECT 1 FROM cloudflare_oauth_connections c WHERE c.id = s.target_connection_id AND c.organization_id = s.organization_id
      ))
    ) THEN ''
    ELSE s.code_verifier_iv
  END,
  s.redirect_uri,
  s.scopes,
  s.expires_at,
  CASE
    WHEN s.consumed_at IS NULL AND s.target_connection_id IS NOT NULL AND (
      (s.flow_source = 'accounts' AND NOT EXISTS (
        SELECT 1 FROM cloudflare_accounts a WHERE a.id = s.target_connection_id AND a.organization_id = s.organization_id
      ))
      OR (s.flow_source = 'integrations' AND NOT EXISTS (
        SELECT 1 FROM cloudflare_oauth_connections c WHERE c.id = s.target_connection_id AND c.organization_id = s.organization_id
      ))
    ) THEN CURRENT_TIMESTAMP
    ELSE s.consumed_at
  END,
  s.created_at,
  s.flow_source,
  s.requested_features_json,
  s.select_accounts,
  s.response_mode,
  CASE
    WHEN s.flow_source = 'integrations' AND s.target_connection_id IS NOT NULL AND EXISTS (
      SELECT 1 FROM cloudflare_oauth_connections c WHERE c.id = s.target_connection_id AND c.organization_id = s.organization_id
    ) THEN s.target_connection_id
    ELSE NULL
  END,
  CASE
    WHEN s.flow_source = 'accounts' AND s.target_connection_id IS NOT NULL AND EXISTS (
      SELECT 1 FROM cloudflare_accounts a WHERE a.id = s.target_connection_id AND a.organization_id = s.organization_id
    ) THEN s.target_connection_id
    ELSE NULL
  END
FROM oauth_states s;

INSERT INTO _mig0039_assertions (check_name, ok)
SELECT 'oauth_states_new_count_parity',
       CASE WHEN (SELECT COUNT(*) FROM oauth_states_new) = (SELECT row_count FROM _mig0039_expected_counts WHERE table_name = 'oauth_states') THEN 1 ELSE 0 END;

DROP TABLE oauth_states;
ALTER TABLE oauth_states_new RENAME TO oauth_states;

-- Recreate ALL pre-existing (0001, 0008) + new indexes on oauth_states
CREATE INDEX IF NOT EXISTS idx_oauth_states_hash ON oauth_states(state_hash);
CREATE INDEX IF NOT EXISTS idx_oauth_states_expires ON oauth_states(expires_at, consumed_at);
CREATE INDEX IF NOT EXISTS idx_oauth_states_target_conn ON oauth_states(target_connection_id);
CREATE INDEX IF NOT EXISTS idx_oauth_states_target_acct ON oauth_states(target_account_id);

-- ----------------------------------------------------------------------------
-- STEP 4: Rebuild cloudflare_oauth_pending (typed scope columns + composite FKs + all 4 indexes)
-- ----------------------------------------------------------------------------
CREATE TABLE cloudflare_oauth_pending_new (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  encrypted_access_token TEXT NOT NULL,
  access_token_iv TEXT NOT NULL,
  encrypted_refresh_token TEXT,
  refresh_token_iv TEXT,
  key_version TEXT NOT NULL DEFAULT 'v1',
  token_expires_at TEXT,
  scopes TEXT NOT NULL,
  oauth_redirect_uri TEXT,
  subject_email TEXT,
  accounts_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  requested_scopes_json TEXT NOT NULL DEFAULT '[]',
  scope_grant_status TEXT,
  scope_response_provenance TEXT CHECK (
    scope_response_provenance IS NULL OR
    scope_response_provenance IN ('provider_explicit', 'omitted_inferred', 'explicit_empty', 'provider_invalid', 'unknown')
  ),
  scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0 CHECK (scope_confirmed_by_provider IN (0, 1)),
  needs_user_attention INTEGER NOT NULL DEFAULT 0 CHECK (needs_user_attention IN (0, 1)),
  missing_scopes_json TEXT NOT NULL DEFAULT '[]',
  extra_scopes_json TEXT NOT NULL DEFAULT '[]',
  rejected_scopes_json TEXT NOT NULL DEFAULT '[]',
  target_account_id TEXT,
  target_connection_id TEXT,
  FOREIGN KEY (organization_id, target_account_id)
    REFERENCES cloudflare_accounts(organization_id, id) ON DELETE NO ACTION,
  FOREIGN KEY (organization_id, target_connection_id)
    REFERENCES cloudflare_oauth_connections(organization_id, id) ON DELETE NO ACTION
);

INSERT INTO oauth_reconciliation_issues (
  id, run_id, organization_id, source_table, source_id, cf_account_id, issue_code, raw_evidence_json, resolution_status, created_at
)
SELECT
  lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' || substr('89ab', abs(random()) % 4 + 1, 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
  NULL,
  p.organization_id,
  'cloudflare_oauth_pending',
  p.id,
  NULL,
  'PENDING_MALFORMED_ACCOUNTS_JSON',
  json_object('consumed_at', p.consumed_at, 'accounts_json_valid', json_valid(p.accounts_json)),
  'open',
  COALESCE(p.created_at, CURRENT_TIMESTAMP)
FROM cloudflare_oauth_pending p
WHERE json_valid(p.accounts_json) = 0;

INSERT INTO cloudflare_oauth_pending_new (
  id, organization_id, user_id, token_hash,
  encrypted_access_token, access_token_iv, encrypted_refresh_token, refresh_token_iv,
  key_version, token_expires_at, scopes, oauth_redirect_uri, subject_email, accounts_json,
  expires_at, consumed_at, created_at,
  requested_scopes_json, scope_grant_status, scope_response_provenance,
  scope_confirmed_by_provider, needs_user_attention,
  missing_scopes_json, extra_scopes_json, rejected_scopes_json,
  target_account_id, target_connection_id
)
SELECT
  p.id, p.organization_id, p.user_id, p.token_hash,
  p.encrypted_access_token, p.access_token_iv, p.encrypted_refresh_token, p.refresh_token_iv,
  p.key_version, p.token_expires_at, p.scopes, p.oauth_redirect_uri, p.subject_email, p.accounts_json,
  p.expires_at, p.consumed_at, p.created_at,
  CASE
    WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object'
      AND json_type(p.accounts_json, '$.scopeMetadata.requestedScopes') = 'array'
    THEN json_extract(p.accounts_json, '$.scopeMetadata.requestedScopes')
    ELSE '[]'
  END,
  CASE
    WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object'
      AND json_type(p.accounts_json, '$.scopeMetadata.scopeGrantStatus') = 'text'
    THEN json_extract(p.accounts_json, '$.scopeMetadata.scopeGrantStatus')
    ELSE NULL
  END,
  CASE
    WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object'
      AND json_extract(p.accounts_json, '$.scopeMetadata.provenance') IN ('provider_explicit', 'omitted_inferred', 'explicit_empty', 'provider_invalid', 'unknown')
    THEN json_extract(p.accounts_json, '$.scopeMetadata.provenance')
    ELSE 'unknown'
  END,
  CASE
    WHEN p.consumed_at IS NOT NULL THEN 0
    WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object'
      AND json_extract(p.accounts_json, '$.scopeMetadata.provenance') = 'provider_explicit'
      AND json_extract(p.accounts_json, '$.scopeMetadata.scopeConfirmedByProvider') = 1
    THEN 1
    ELSE 0
  END,
  CASE
    WHEN p.consumed_at IS NOT NULL THEN 0
    WHEN json_valid(p.accounts_json) = 0 THEN 1
    WHEN json_type(p.accounts_json) = 'object' AND json_type(p.accounts_json, '$.scopeMetadata') = 'object'
      AND json_extract(p.accounts_json, '$.scopeMetadata.needsUserAttention') = 1
    THEN 1
    WHEN json_type(p.accounts_json) = 'object' AND json_type(p.accounts_json, '$.scopeMetadata') = 'object'
      AND json_extract(p.accounts_json, '$.scopeMetadata.provenance') = 'provider_explicit'
      AND json_extract(p.accounts_json, '$.scopeMetadata.scopeGrantStatus') = 'provider_confirmed_full'
      AND COALESCE(json_array_length(json_extract(p.accounts_json, '$.scopeMetadata.missingRequestedScopes')), 0) = 0
      AND COALESCE(json_array_length(json_extract(p.accounts_json, '$.scopeMetadata.extraGrantedScopes')), 0) = 0
      AND COALESCE(json_array_length(json_extract(p.accounts_json, '$.scopeMetadata.rejectedProviderScopes')), 0) = 0
    THEN 0
    ELSE 1
  END,
  CASE
    WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object'
      AND json_type(p.accounts_json, '$.scopeMetadata.missingRequestedScopes') = 'array'
    THEN json_extract(p.accounts_json, '$.scopeMetadata.missingRequestedScopes')
    ELSE '[]'
  END,
  CASE
    WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object'
      AND json_type(p.accounts_json, '$.scopeMetadata.extraGrantedScopes') = 'array'
    THEN json_extract(p.accounts_json, '$.scopeMetadata.extraGrantedScopes')
    ELSE '[]'
  END,
  CASE
    WHEN json_valid(p.accounts_json) = 1 AND json_type(p.accounts_json) = 'object'
      AND json_type(p.accounts_json, '$.scopeMetadata.rejectedProviderScopes') = 'array'
    THEN json_extract(p.accounts_json, '$.scopeMetadata.rejectedProviderScopes')
    ELSE '[]'
  END,
  NULL,
  NULL
FROM cloudflare_oauth_pending p;

INSERT INTO _mig0039_assertions (check_name, ok)
SELECT 'cf_oauth_pending_new_count_parity',
       CASE WHEN (SELECT COUNT(*) FROM cloudflare_oauth_pending_new) = (SELECT row_count FROM _mig0039_expected_counts WHERE table_name = 'cloudflare_oauth_pending') THEN 1 ELSE 0 END;

DROP TABLE cloudflare_oauth_pending;
ALTER TABLE cloudflare_oauth_pending_new RENAME TO cloudflare_oauth_pending;

-- Recreate ALL pre-existing (0013) + cleanup + target indexes on cloudflare_oauth_pending
CREATE INDEX IF NOT EXISTS idx_cf_oauth_pending_org ON cloudflare_oauth_pending(organization_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_cf_oauth_pending_cleanup ON cloudflare_oauth_pending(expires_at, consumed_at);
CREATE INDEX IF NOT EXISTS idx_cf_oauth_pending_target_acct ON cloudflare_oauth_pending(target_account_id);
CREATE INDEX IF NOT EXISTS idx_cf_oauth_pending_target_conn ON cloudflare_oauth_pending(target_connection_id);

-- ----------------------------------------------------------------------------
-- STEP 5: Validate final row-count parity & foreign-key integrity, then drop staging
-- ----------------------------------------------------------------------------
INSERT INTO _mig0039_assertions (check_name, ok)
SELECT 'oauth_states_post_rename_parity',
       CASE WHEN (SELECT COUNT(*) FROM oauth_states) = (SELECT row_count FROM _mig0039_expected_counts WHERE table_name = 'oauth_states') THEN 1 ELSE 0 END;
INSERT INTO _mig0039_assertions (check_name, ok)
SELECT 'cf_oauth_pending_post_rename_parity',
       CASE WHEN (SELECT COUNT(*) FROM cloudflare_oauth_pending) = (SELECT row_count FROM _mig0039_expected_counts WHERE table_name = 'cloudflare_oauth_pending') THEN 1 ELSE 0 END;
INSERT INTO _mig0039_assertions (check_name, ok)
SELECT 'oauth_states_zero_cross_org_targets',
       CASE WHEN NOT EXISTS (
         SELECT 1 FROM oauth_states s
          WHERE (s.target_account_id IS NOT NULL AND NOT EXISTS (
                  SELECT 1 FROM cloudflare_accounts a WHERE a.id = s.target_account_id AND a.organization_id = s.organization_id
                ))
             OR (s.target_connection_id IS NOT NULL AND NOT EXISTS (
                  SELECT 1 FROM cloudflare_oauth_connections c WHERE c.id = s.target_connection_id AND c.organization_id = s.organization_id
                ))
       ) THEN 1 ELSE 0 END;

DROP TABLE _mig0039_expected_counts;
DROP TABLE _mig0039_assertions;

-- ----------------------------------------------------------------------------
-- STEP 6: Create junction table, junction indexes & Group B/C additive schema
--         (guarantees all backfill target columns exist prior to Step 7)
-- ----------------------------------------------------------------------------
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
ALTER TABLE cloudflare_oauth_connections ADD COLUMN scope_discrepancy_summary_json TEXT;
ALTER TABLE cloudflare_oauth_connections ADD COLUMN refresh_lock_id TEXT;
ALTER TABLE cloudflare_oauth_connections ADD COLUMN refresh_lock_until TEXT;
ALTER TABLE cloudflare_oauth_connections ADD COLUMN connection_label TEXT;

CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_org_user_subject
  ON cloudflare_oauth_connections(organization_id, user_id, subject_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_refresh_lock
  ON cloudflare_oauth_connections(id, refresh_lock_until);

ALTER TABLE cloudflare_accounts ADD COLUMN scope_response_provenance TEXT CHECK (
  scope_response_provenance IS NULL OR
  scope_response_provenance IN ('provider_explicit', 'omitted_inferred', 'explicit_empty', 'provider_invalid', 'unknown')
);
ALTER TABLE cloudflare_accounts ADD COLUMN scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0 CHECK (scope_confirmed_by_provider IN (0, 1));
ALTER TABLE cloudflare_accounts ADD COLUMN needs_user_attention INTEGER NOT NULL DEFAULT 0 CHECK (needs_user_attention IN (0, 1));
ALTER TABLE cloudflare_accounts ADD COLUMN extra_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_accounts ADD COLUMN rejected_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_accounts ADD COLUMN lost_scopes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cloudflare_accounts ADD COLUMN scope_discrepancy_summary_json TEXT;

CREATE INDEX IF NOT EXISTS idx_cf_accounts_refresh_lock
  ON cloudflare_accounts(id, refresh_lock_until);
CREATE INDEX IF NOT EXISTS idx_broker_oauth_pending_cleanup
  ON broker_oauth_pending(expires_at, consumed_at);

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
  scope_discrepancy_summary_json TEXT,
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
  CHECK (NOT (is_primary_for_account = 1 AND link_status IN ('disconnected', 'revoked', 'superseded'))),
  FOREIGN KEY (organization_id, connection_id)
    REFERENCES cloudflare_oauth_connections(organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, cloudflare_account_id)
    REFERENCES cloudflare_accounts(organization_id, id) ON DELETE CASCADE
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

-- ----------------------------------------------------------------------------
-- STEP 7: Deterministic scrub and status/provenance/scope backfills (F1 - F4)
-- ----------------------------------------------------------------------------
-- F1: Scrub stale, broker, api_token, orphan, or cross-org oauth_connection_id pointers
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

-- F2: Normalize legacy statuses & compute account provenance, confirmation, attention
UPDATE cloudflare_accounts
SET scope_grant_status = CASE scope_grant_status
  WHEN 'partial' THEN 'provider_confirmed_partial'
  WHEN 'unknown_omitted' THEN 'omitted_identical_inferred'
  ELSE scope_grant_status
END
WHERE scope_grant_status IN ('partial', 'unknown_omitted');

UPDATE cloudflare_accounts
SET
  scope_response_provenance = COALESCE(
    scope_response_provenance,
    CASE scope_grant_status
      WHEN 'provider_confirmed_full' THEN 'provider_explicit'
      WHEN 'provider_confirmed_partial' THEN 'provider_explicit'
      WHEN 'omitted_identical_inferred' THEN 'omitted_inferred'
      WHEN 'explicit_empty_unconfirmed' THEN 'explicit_empty'
      WHEN 'invalid_provider_scope' THEN 'provider_invalid'
      ELSE 'unknown'
    END
  ),
  scope_confirmed_by_provider = CASE
    WHEN auth_type = 'oauth'
      AND status = 'connected'
      AND COALESCE(scope_response_provenance, CASE scope_grant_status WHEN 'provider_confirmed_full' THEN 'provider_explicit' WHEN 'provider_confirmed_partial' THEN 'provider_explicit' ELSE 'unknown' END) = 'provider_explicit'
    THEN 1 ELSE 0
  END,
  needs_user_attention = CASE
    WHEN auth_type = 'oauth' AND (
      status != 'connected'
      OR scope_grant_status IS NULL
      OR scope_grant_status != 'provider_confirmed_full'
      OR COALESCE(json_valid(granted_scopes_json), 0) = 0
      OR COALESCE(json_valid(missing_scopes_json), 1) = 0
      OR COALESCE(json_valid(extra_scopes_json), 1) = 0
      OR COALESCE(json_valid(rejected_scopes_json), 1) = 0
      OR COALESCE(json_valid(lost_scopes_json), 1) = 0
      OR (json_valid(missing_scopes_json) = 1 AND json_array_length(missing_scopes_json) > 0)
      OR (json_valid(extra_scopes_json) = 1 AND json_array_length(extra_scopes_json) > 0)
      OR (json_valid(rejected_scopes_json) = 1 AND json_array_length(rejected_scopes_json) > 0)
      OR (json_valid(lost_scopes_json) = 1 AND json_array_length(lost_scopes_json) > 0)
    )
    THEN 1 ELSE 0
  END
WHERE auth_type = 'oauth';

-- F3: Conservative connection scope_grant_status (rank 0 for null/unknown, never LIMIT 1)
UPDATE cloudflare_oauth_connections
SET scope_grant_status = COALESCE(
  scope_grant_status,
  (
    SELECT CASE MIN(
      CASE a.scope_grant_status
        WHEN 'explicit_empty_unconfirmed' THEN 1
        WHEN 'invalid_provider_scope' THEN 2
        WHEN 'omitted_identical_inferred' THEN 3
        WHEN 'provider_confirmed_partial' THEN 4
        WHEN 'provider_confirmed_full' THEN 5
        ELSE 0
      END
    )
      WHEN 0 THEN 'unknown_unconfirmed'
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
);

-- F4: Connection provenance, strict provider confirmation & user-attention flag
--     (array unions & granted_features_json completed deterministically in Step 10 TS reconciler)
UPDATE cloudflare_oauth_connections
SET
  scope_response_provenance = COALESCE(
    scope_response_provenance,
    CASE scope_grant_status
      WHEN 'provider_confirmed_full' THEN 'provider_explicit'
      WHEN 'provider_confirmed_partial' THEN 'provider_explicit'
      WHEN 'omitted_identical_inferred' THEN 'omitted_inferred'
      WHEN 'explicit_empty_unconfirmed' THEN 'explicit_empty'
      WHEN 'invalid_provider_scope' THEN 'provider_invalid'
      ELSE 'unknown'
    END
  ),
  scope_confirmed_by_provider = CASE
    WHEN status = 'connected'
      AND COALESCE(scope_response_provenance, CASE scope_grant_status WHEN 'provider_confirmed_full' THEN 'provider_explicit' WHEN 'provider_confirmed_partial' THEN 'provider_explicit' ELSE 'unknown' END) = 'provider_explicit'
    THEN 1 ELSE 0
  END,
  needs_user_attention = CASE
    WHEN status != 'connected'
      OR scope_grant_status IS NULL
      OR scope_grant_status != 'provider_confirmed_full'
      OR EXISTS (
        SELECT 1 FROM cloudflare_accounts a
         WHERE a.oauth_connection_id = cloudflare_oauth_connections.id
           AND a.organization_id = cloudflare_oauth_connections.organization_id
           AND a.needs_user_attention = 1
      )
    THEN 1 ELSE 0
  END;

-- ----------------------------------------------------------------------------
-- STEP 8: Materialize primary junction relationships (F5)
--         Note: only active/error/expired links may carry is_primary_for_account = 1;
--         disconnected/revoked accounts cannot hold is_primary_for_account = 1 and
--         have oauth_connection_id cleared to match Decision 1 + CHECK invariant!
-- ----------------------------------------------------------------------------
UPDATE cloudflare_accounts
SET oauth_connection_id = NULL
WHERE oauth_connection_id IS NOT NULL
  AND auth_type = 'oauth'
  AND COALESCE(connection_origin, 'direct') != 'broker'
  AND (
    status = 'disconnected'
    OR EXISTS (
      SELECT 1 FROM cloudflare_oauth_connections c
       WHERE c.id = cloudflare_accounts.oauth_connection_id
         AND c.organization_id = cloudflare_accounts.organization_id
         AND c.status IN ('disconnected', 'revoked')
    )
  );

INSERT INTO cloudflare_oauth_connection_accounts (
  id, organization_id, connection_id, cloudflare_account_id, cf_account_id,
  cf_account_name, cf_account_type, link_status, is_primary_for_account,
  scope_grant_status, requested_scopes_json, granted_scopes_json, missing_scopes_json,
  extra_scopes_json, rejected_scopes_json, lost_scopes_json,
  scope_response_provenance, scope_confirmed_by_provider, needs_user_attention,
  authorized_features_json, permission_probe_json, last_permission_check_at,
  workers_read_verified, connected_at, last_verified_at, disconnected_at, revoked_at,
  created_at, updated_at
)
SELECT
  lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' || substr('89ab', abs(random()) % 4 + 1, 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
  a.organization_id, a.oauth_connection_id, a.id, LOWER(a.cf_account_id),
  a.account_name, a.cf_account_type,
  CASE
    WHEN c.status = 'expired' OR a.status = 'expired' THEN 'expired'
    WHEN c.status = 'error' OR a.status = 'error' THEN 'error'
    ELSE 'active'
  END,
  1,
  COALESCE(a.scope_grant_status, c.scope_grant_status),
  COALESCE(a.requested_scopes_json, c.requested_scopes_json, '[]'),
  COALESCE(a.granted_scopes_json, c.granted_scopes_json, '[]'),
  COALESCE(a.missing_scopes_json, c.missing_scopes_json, '[]'),
  COALESCE(a.extra_scopes_json, c.extra_scopes_json, '[]'),
  COALESCE(a.rejected_scopes_json, c.rejected_scopes_json, '[]'),
  COALESCE(a.lost_scopes_json, c.lost_scopes_json, '[]'),
  COALESCE(a.scope_response_provenance, c.scope_response_provenance, 'unknown'),
  CASE
    WHEN c.status = 'connected' AND a.status = 'connected'
      AND COALESCE(a.scope_response_provenance, c.scope_response_provenance, 'unknown') = 'provider_explicit'
      AND COALESCE(a.scope_confirmed_by_provider, c.scope_confirmed_by_provider, 0) = 1
    THEN 1 ELSE 0
  END,
  CASE
    WHEN c.status != 'connected' OR a.status != 'connected'
      OR COALESCE(a.needs_user_attention, c.needs_user_attention, 1) = 1
    THEN 1 ELSE 0
  END,
  COALESCE(a.authorized_features_json, c.granted_features_json, '[]'),
  a.permission_probe_json,
  a.last_permission_check_at,
  CASE
    WHEN a.status = 'connected'
      AND json_valid(a.permission_probe_json) = 1
      AND json_extract(a.permission_probe_json, '$.capabilities.workers.state') = 'granted'
    THEN 1 ELSE 0
  END,
  COALESCE(c.connected_at, a.created_at),
  a.last_verified_at, c.disconnected_at, c.revoked_at, a.created_at, a.updated_at
FROM cloudflare_accounts a
JOIN cloudflare_oauth_connections c
  ON c.id = a.oauth_connection_id
 AND c.organization_id = a.organization_id
WHERE a.oauth_connection_id IS NOT NULL
  AND a.auth_type = 'oauth'
  AND COALESCE(a.connection_origin, 'direct') != 'broker'
  AND a.status != 'disconnected'
  AND c.status NOT IN ('disconnected', 'revoked')
  AND NOT EXISTS (
    SELECT 1 FROM cloudflare_oauth_connection_accounts j
     WHERE j.connection_id = a.oauth_connection_id
       AND j.cloudflare_account_id = a.id
  );

-- ----------------------------------------------------------------------------
-- STEP 9: Install validation, acyclic synchronization & cleanup triggers (Group G)
-- ----------------------------------------------------------------------------
-- 9.1 Selective parent BEFORE DELETE target nullification (F-03)
CREATE TRIGGER IF NOT EXISTS trg_cf_accounts_clear_oauth_targets_delete
  BEFORE DELETE ON cloudflare_accounts
  BEGIN
    UPDATE oauth_states SET target_account_id = NULL WHERE target_account_id = OLD.id;
    UPDATE cloudflare_oauth_pending SET target_account_id = NULL WHERE target_account_id = OLD.id;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_clear_targets_and_ptr_delete
  BEFORE DELETE ON cloudflare_oauth_connections
  BEGIN
    UPDATE oauth_states SET target_connection_id = NULL WHERE target_connection_id = OLD.id;
    UPDATE cloudflare_oauth_pending SET target_connection_id = NULL WHERE target_connection_id = OLD.id;
    UPDATE cloudflare_accounts
       SET status = 'disconnected',
           status_message = 'OAuth connection removed',
           encrypted_access_token = NULL,
           access_token_iv = NULL,
           encrypted_refresh_token = NULL,
           refresh_token_iv = NULL,
           token_expires_at = NULL,
           authorized_features_json = '[]',
           granted_capabilities_json = '[]',
           permissions_json = '[]'
     WHERE oauth_connection_id = OLD.id;
    UPDATE cloudflare_oauth_connection_accounts
       SET is_primary_for_account = 0,
           link_status = 'revoked'
     WHERE connection_id = OLD.id
       AND is_primary_for_account = 1;
  END;

-- 9.2 Junction identity & immutability validation triggers (carried from B.0 G3)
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

-- 9.3 Acyclic junction -> account one-way synchronization triggers (F-04)
CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_accts_sync_primary_insert
  AFTER INSERT ON cloudflare_oauth_connection_accounts
  WHEN NEW.is_primary_for_account = 1
  BEGIN
    UPDATE cloudflare_accounts
       SET oauth_connection_id = NEW.connection_id
     WHERE id = NEW.cloudflare_account_id
       AND oauth_connection_id IS NOT NEW.connection_id;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_accts_sync_primary_update
  AFTER UPDATE OF is_primary_for_account, link_status ON cloudflare_oauth_connection_accounts
  BEGIN
    UPDATE cloudflare_accounts
       SET oauth_connection_id = CASE
         WHEN NEW.is_primary_for_account = 1 THEN NEW.connection_id
         WHEN OLD.is_primary_for_account = 1 AND NEW.is_primary_for_account = 0
              AND oauth_connection_id = OLD.connection_id
              AND NOT EXISTS (
                SELECT 1 FROM cloudflare_oauth_connection_accounts j
                 WHERE j.cloudflare_account_id = NEW.cloudflare_account_id
                   AND j.is_primary_for_account = 1
              )
         THEN NULL
         ELSE oauth_connection_id
       END
     WHERE id = NEW.cloudflare_account_id
       AND oauth_connection_id IS NOT (
         CASE
           WHEN NEW.is_primary_for_account = 1 THEN NEW.connection_id
           WHEN OLD.is_primary_for_account = 1 AND NEW.is_primary_for_account = 0
                AND oauth_connection_id = OLD.connection_id
                AND NOT EXISTS (
                  SELECT 1 FROM cloudflare_oauth_connection_accounts j
                   WHERE j.cloudflare_account_id = NEW.cloudflare_account_id
                     AND j.is_primary_for_account = 1
                )
           THEN NULL
           ELSE oauth_connection_id
         END
       );
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_conn_accts_sync_primary_delete
  AFTER DELETE ON cloudflare_oauth_connection_accounts
  WHEN OLD.is_primary_for_account = 1
    AND EXISTS (SELECT 1 FROM cloudflare_accounts a WHERE a.id = OLD.cloudflare_account_id)
  BEGIN
    UPDATE cloudflare_accounts
       SET oauth_connection_id = NULL
     WHERE id = OLD.cloudflare_account_id
       AND oauth_connection_id = OLD.connection_id
       AND NOT EXISTS (
         SELECT 1 FROM cloudflare_oauth_connection_accounts j
          WHERE j.cloudflare_account_id = OLD.cloudflare_account_id
            AND j.is_primary_for_account = 1
       );
  END;

-- 9.4 Read-only primary-pointer invariant triggers on cloudflare_accounts (acyclic)
CREATE TRIGGER IF NOT EXISTS trg_cf_accounts_oauth_ptr_insert
  BEFORE INSERT ON cloudflare_accounts
  BEGIN
    SELECT CASE
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND (NEW.auth_type != 'oauth' OR COALESCE(NEW.connection_origin, 'direct') = 'broker')
      THEN RAISE(ABORT, 'oauth_connection_id is only permitted for direct OAuth cloudflare_accounts')
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM cloudflare_oauth_connections c
           WHERE c.id = NEW.oauth_connection_id AND c.organization_id = NEW.organization_id
        )
      THEN RAISE(ABORT, 'oauth_connection_id must belong to the same organization')
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM cloudflare_oauth_connection_accounts j
           WHERE j.connection_id = NEW.oauth_connection_id
             AND j.cloudflare_account_id = NEW.id
             AND j.organization_id = NEW.organization_id
             AND j.is_primary_for_account = 1
             AND j.link_status NOT IN ('disconnected', 'revoked', 'superseded')
        )
      THEN RAISE(ABORT, 'oauth_connection_id requires an active primary junction link')
      WHEN NEW.oauth_connection_id IS NULL
        AND EXISTS (
          SELECT 1 FROM cloudflare_oauth_connection_accounts j
           WHERE j.cloudflare_account_id = NEW.id AND j.is_primary_for_account = 1
        )
      THEN RAISE(ABORT, 'Cannot clear oauth_connection_id while a primary junction link exists')
    END;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_accounts_oauth_ptr_update
  BEFORE UPDATE OF oauth_connection_id, auth_type, connection_origin, organization_id ON cloudflare_accounts
  BEGIN
    SELECT CASE
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND (NEW.auth_type != 'oauth' OR COALESCE(NEW.connection_origin, 'direct') = 'broker')
      THEN RAISE(ABORT, 'oauth_connection_id is only permitted for direct OAuth cloudflare_accounts')
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM cloudflare_oauth_connections c
           WHERE c.id = NEW.oauth_connection_id AND c.organization_id = NEW.organization_id
        )
      THEN RAISE(ABORT, 'oauth_connection_id must belong to the same organization')
      WHEN NEW.oauth_connection_id IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM cloudflare_oauth_connection_accounts j
           WHERE j.connection_id = NEW.oauth_connection_id
             AND j.cloudflare_account_id = NEW.id
             AND j.organization_id = NEW.organization_id
             AND j.is_primary_for_account = 1
             AND j.link_status NOT IN ('disconnected', 'revoked', 'superseded')
        )
      THEN RAISE(ABORT, 'oauth_connection_id requires an active primary junction link')
      WHEN NEW.oauth_connection_id IS NULL
        AND EXISTS (
          SELECT 1 FROM cloudflare_oauth_connection_accounts j
           WHERE j.cloudflare_account_id = NEW.id AND j.is_primary_for_account = 1
        )
      THEN RAISE(ABORT, 'Cannot clear oauth_connection_id while a primary junction link exists')
    END;
  END;

-- 9.5 Ownership immutability triggers on oauth_states & cloudflare_oauth_pending
CREATE TRIGGER IF NOT EXISTS trg_oauth_states_validate_update
  BEFORE UPDATE ON oauth_states
  BEGIN
    SELECT CASE
      WHEN NEW.organization_id != OLD.organization_id OR NEW.user_id != OLD.user_id
      THEN RAISE(ABORT, 'oauth_states ownership is immutable')
    END;
  END;

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_pending_validate_update
  BEFORE UPDATE ON cloudflare_oauth_pending
  BEGIN
    SELECT CASE
      WHEN NEW.organization_id != OLD.organization_id OR NEW.user_id != OLD.user_id
      THEN RAISE(ABORT, 'cloudflare_oauth_pending ownership is immutable')
    END;
  END;
```

- **Step 8 Edge-Case Catch (`[STATIC DESIGN ANALYSIS]`):** Notice the explicit pre-`INSERT` scrub in Step 8 clearing `oauth_connection_id = NULL` on any pre-0039 account whose `status = 'disconnected'` or whose linked `cloudflare_oauth_connections.status IN ('disconnected', 'revoked')`. Without that scrub, `B.0.1` Section 7 (`:144`) `CHECK (NOT (is_primary_for_account = 1 AND link_status IN ('disconnected', 'revoked', 'superseded')))` would fail `F5` when inserting a disconnected primary junction row!
- **Step 10 (Mandatory Resumable TypeScript Reconciler):** Runs cursor-paginated (`ORDER BY id ASC LIMIT 50`) against `cloudflare_oauth_connections` via `oauth_reconciliation_runs`, restoring historical secondary links (`is_primary_for_account = 0`) from `authorized_account_ids_json`, unioning `missing`/`extra`/`rejected`/`lost` scope arrays, recalculating `granted_features_json` via `evaluateGrantedFeatureAccess()`, preserving conflicting evidence in `scope_discrepancy_summary_json` + `oauth_reconciliation_issues`, and writing zero mutations to raw `authorized_account_ids_json`.
- **Step 11 (Cutover Invariant Validation):** Executes automated verification asserting:
  1. `0` `cloudflare_accounts` with `oauth_connection_id IS NOT NULL` lacking a matching active `is_primary_for_account = 1` junction row;
  2. `0` `cloudflare_oauth_connection_accounts` rows with `is_primary_for_account = 1` and `link_status IN ('disconnected', 'revoked', 'superseded')`;
  3. `0` rows in `oauth_reconciliation_runs` stuck in `'running'`;
  4. `0` leftover `_mig*` / `*_new` tables and `0` `PRAGMA foreign_key_check` violations;
  5. `17/17` encrypted D1 table scan coverage cleanly passing `verifyAllEncryptedSecrets()`.

---

## 6. One Authoritative Primary Connection Lifecycle

```text
  [No Account]
       │
       ├──(API Token / Broker Create)──▶ [Unlinked Account] (oauth_connection_id = NULL, 0 primary links)
       │
       └──(OAuth Callback / Confirm / Integrations Callback — 6-Step Sequence)
               1. INSERT cloudflare_accounts(..., oauth_connection_id = NULL)
               2. INSERT/UPDATE cloudflare_oauth_connections
               3. INSERT/UPSERT junction link (is_primary_for_account = 0)
               4. (Optional if promoting) Demote prior primary (is_primary = 0) -> Promote new primary (is_primary = 1, link_status = 'active')
               5. AFTER trigger syncs cloudflare_accounts.oauth_connection_id = conn_id
               │
               ▼
       [Primary Linked] (connA: is_primary_for_account = 1, link_status = 'active'; account.oauth_connection_id = connA)
               │
               ├──(Add Secondary Connection B, keep A)──▶ connB inserted with is_primary = 0, link_status = 'active' (connA stays primary)
               │
               ├──(POST /api/accounts/:id/select-connection to connB [org_admin/super_admin only])
               │       1. Demote connA (is_primary = 0, link_status = 'active')
               │       2. Promote connB (is_primary = 1, link_status = 'active') -> AFTER trigger syncs oauth_connection_id = connB
               │       3. Update cloudflare_accounts credential/scope cache for connB
               │
               ├──(Convert to API Token or Broker)
               │       1. Demote connA (is_primary = 0, link_status = 'superseded') -> AFTER trigger sets oauth_connection_id = NULL
               │       2. Update cloudflare_accounts to api_token / broker
               │
               ├──(Disconnect or Revoke connA — Decision 1: NO auto-failover!)
               │       1. Update cloudflare_accounts (status = 'disconnected', clear tokens; do not touch oauth_connection_id yet)
               │       2. Demote connA link (is_primary = 0, link_status = 'disconnected'|'revoked') -> AFTER trigger sets oauth_connection_id = NULL
               │       3. Sibling connB stays (is_primary = 0, link_status = 'active') awaiting explicit admin promotion
               │
               └──(Delete Account / Delete Connection / DELETE FROM users)
                       • DELETE account: check sibling junction links BEFORE upstream revoke; BEFORE DELETE nulls oauth_states/pending target_account_id; CASCADE removes junction rows; EXISTS guard makes AFTER DELETE no-op.
                       • DELETE connection / user: BEFORE DELETE nulls target_connection_id, marks accounts disconnected, sets primary junction rows (is_primary = 0, link_status = 'revoked') -> AFTER UPDATE nulls oauth_connection_id = NULL; CASCADE drops junction rows; accounts + 21 downstream tables preserved.
```

---

## 7. One Authoritative Refresh Lease Lifecycle

All three direct OAuth refresh entrypoints (`resolveAccountToken()` in `credentials.ts`, `POST /api/integrations/cloudflare/refresh` in `cloudflare-integrations.ts`, and `POST /api/accounts/:id/quick-connect` in `accounts.ts`) MUST delegate to a single shared `refreshOAuthTokenWithLease()` helper (`[PROPOSED DESIGN]`):

```text
Constants:
  LOCK_TTL_SECONDS            = 45          // 45,000 ms
  LEASE_RENEWAL_THRESHOLD_MS  = 15_000      // conditional synchronous extendRefreshLease() threshold (NOT periodic timer)
  UPSTREAM_REFRESH_TIMEOUT_MS = 12_000      // AbortController on POST /oauth2/token, 0 auto-retries
  OPTIONAL_PROBE_TIMEOUT_MS   = 6_000       // AbortController signal on quick-connect probe calls
  WAIT_MAX_MS                 = 10_000      // Poll schedule [120, 220, 350, 500, 750, 1000] + 0..50ms jitter
  PROACTIVE_REFRESH_WINDOW_MS = 120_000     // 120s lockless valid-token fast path

Target Resolution:
  • If oauth_connection_id IS NOT NULL -> lock on cloudflare_oauth_connections(id, refresh_lock_id, refresh_lock_until).
  • Else (legacy oauth_connection_id IS NULL) -> lock on cloudflare_accounts(id, refresh_lock_id, refresh_lock_until).

Execution Protocol:
  1. Lockless Fast-Path Pre-Check:
     Read target row. Abort if status IN ('revoked','disconnected'). If not forced refresh, status == 'connected',
     encrypted_access_token present, and token_expires_at - now > 120_000 ms -> decrypt & return token (0 D1 writes).

  2. Atomic CAS Acquire:
     UPDATE <target_table>
        SET refresh_lock_id = :lockId, refresh_lock_until = :lockUntilIso (+45s), updated_at = :nowIso
      WHERE id = :targetId AND organization_id = :orgId
        AND status NOT IN ('revoked', 'disconnected')
        AND (refresh_lock_until IS NULL OR refresh_lock_until <= :nowIso);

  3. Contention / Waiter Backoff (when Step 2 changes === 0):
     Poll D1 up to WAIT_MAX_MS = 10_000 ms:
       • If missing or status IN ('revoked','disconnected') -> fail closed.
       • If status == 'connected' & token_expires_at - now > 120_000 ms & access token present -> decrypt winner's token.
       • If status == 'error' & updated_at >= waitStartAt -> surface winner's failure.
       • If refresh_lock_until IS NULL OR refresh_lock_until <= now -> retry Step 2 CAS within remaining 10s budget.
     On 10s exhaustion -> throw 409 OAUTH_REFRESH_IN_PROGRESS (never make an unlocked /oauth2/token call).

  4. Re-Read & Double-Check Under Lease:
     Re-read target row; abort (release lock in Step 8) if revoked/disconnected; return decrypted token if already refreshed
     and non-forced; if refresh_token missing -> fenced commit status = 'expired' + release lock, abort.

  5. Upstream /oauth2/token Call + Scope Resolution (1 attempt, 12s AbortController timeout):
     • HTTP 400/401/403 -> Checkpoint B renewal check (< 15s) -> fenced DB.batch() status = 'expired',
       scope_confirmed_by_provider = 0, needs_user_attention = 1, preserve old tokens for audit -> 401.
     • HTTP 429/5xx / AbortError / network error -> Checkpoint B renewal check (< 15s) -> fenced DB.batch()
       status = 'error', preserve ALL existing ciphertexts & expiry, needs_user_attention = 1,
       audit refresh_ambiguous_failure -> 502/504 (no auto-retry).
     • Run resolveCloudflareTokenScopeResponse(). If scopeResolution.failClosed === true -> Checkpoint B renewal check ->
       fenced DB.batch() preserving old ciphertexts & expiry, status = 'error', active scopes/features '[]',
       scope_confirmed_by_provider = 0, needs_user_attention = 1 -> 422 INVALID_REFRESH_SCOPE.

  6. Conditional Synchronous Lease Extension (Checkpoints A & B):
     • Checkpoint A (immediately before optional 6s probe in quick-connect):
       if (lockUntilMs - Date.now() < 15_000) extendRefreshLease(+45s); if changes !== 1 -> abort 409 OAUTH_REFRESH_LEASE_LOST.
     • Execute optional probe (<= 6s timeout). If probe fails -> fenced DB.batch() preserving ciphertexts as 'error'/'expired'.
     • Encrypt refreshed tokens (< 50ms).
     • Checkpoint B (immediately before Step 7 commit):
       if (lockUntilMs - Date.now() < 15_000) extendRefreshLease(+45s); if changes !== 1 -> abort 409 OAUTH_REFRESH_LEASE_LOST.

  7. Fenced Atomic DB.batch() Commit (commitNowIso):
     • Statements 1..N-1 (linked primary cloudflare_accounts + active cloudflare_oauth_connection_accounts):
       require AND EXISTS (SELECT 1 FROM <target> t WHERE t.id = :targetId AND t.organization_id = :orgId
         AND t.refresh_lock_id = :lockId AND t.refresh_lock_until > :commitNowIso AND t.status NOT IN ('revoked','disconnected'))
     • Statement N (LAST — <target_table>):
       UPDATE <target_table> SET ..., refresh_lock_id = NULL, refresh_lock_until = NULL
        WHERE id = :targetId AND organization_id = :orgId AND refresh_lock_id = :lockId
          AND refresh_lock_until > :commitNowIso AND status NOT IN ('revoked','disconnected');
     • Verify batchResults[N-1].meta?.changes === 1; if 0 -> zero rows were mutated -> throw 409 OAUTH_REFRESH_LEASE_LOST.

  8. Best-Effort `finally` Release:
     UPDATE <target_table> SET refresh_lock_id = NULL, refresh_lock_until = NULL
      WHERE id = :targetId AND organization_id = :orgId AND refresh_lock_id = :lockId;
```

---

## 8. Cross-Section Consistency Matrix

| Consistency Dimension | Audit Check & Cross-Document Verification (`[VERIFIED FACT]` / `[STATIC DESIGN ANALYSIS]`) | Reconciled Authoritative Rule (`[PROPOSED DESIGN]`) |
| :--- | :--- | :--- |
| **`F-01`–`F-06` Alignment** | `B.0.1` Section 4 remediated `F-01`–`F-06`, but Section 6/7/10.1 diverged on execution order, omitted `scope_discrepancy_summary_json` on 2 tables, and used invalid top-level `RAISE(ABORT)`. | Fully reconciled in Sections 2–7 above with zero internal discrepancies. |
| **Composite FKs & `ON DELETE` Safety** | `oauth_states.organization_id` (`0001:111`) and `cloudflare_oauth_pending.organization_id` (`0013:32`) are `NOT NULL`. Composite `ON DELETE SET NULL` fails in SQLite. | Composite FKs use **`ON DELETE NO ACTION`** paired with selective `BEFORE DELETE` triggers nullifying only `target_account_id` / `target_connection_id` (Step 9.1). |
| **OAuth State & Pending Rebuilds + Index Preservation** | `0001:123` (`idx_oauth_states_hash`), `0008:19-20` (`idx_oauth_states_expires`), and `0013:49` (`idx_cf_oauth_pending_org`) are dropped automatically by `DROP TABLE` during rebuilds; `B.0.1` omitted listing them explicitly. | Step 3 recreates all **4** `oauth_states` indexes (`hash`, `expires`, `target_conn`, `target_acct`); Step 4 recreates all **4** `cloudflare_oauth_pending` indexes (`org`, `cleanup`, `target_acct`, `target_conn`). |
| **Primary Pointer & Delete Triggers** | `B.0.1` Section 7 omitted `trg_cf_oauth_conn_accts_validate_insert/update` (present in `B.0` G3) and `F5` risked inserting `is_primary_for_account = 1` on disconnected rows. | Step 8 scrubs `oauth_connection_id` on disconnected links before `F5`; Step 9 installs `validate_insert/update`, acyclic `AFTER` sync triggers, read-only `BEFORE` ptr checks, and 2-step `BEFORE DELETE ON cloudflare_oauth_connections`. |
| **Historical Reconciliation** | `oauth_reconciliation_runs` and `oauth_reconciliation_issues` must exist in Step 1 before Step 3/4 quarantine inserts, and Step 10 TS reconciler must run before cutover completes. | Enforced cleanly across Steps 1, 3, 4, 10, and 11. |
| **Scope Provenance & `scope_discrepancy_summary_json`** | `B.0.1` Section 6 (`:5-6`) and `F-02` (`:152`) placed `scope_discrepancy_summary_json` on connections, accounts, and links, while Section 7 (`:143`) listed it only on the junction table. | Step 6 DDL adds `scope_discrepancy_summary_json TEXT` to **all three** (`cloudflare_oauth_connections`, `cloudflare_accounts`, `cloudflare_oauth_connection_accounts`). |
| **Encryption Inventory (17 D1 Tables / 24 Pairs + 2 KV Keys) & Fail-Closed Retirement** | `encryption-rotation.ts:118-598` covers only 7 tables (and misses `project_git_triggers.encrypted_github_token`) and catches SQL errors fail-open via `listRowsSafe()`. Verified `key_version` exists on `cloudflare_turnstile_configs` (`0020:9`, PK `organization_id`), `ai_provider_credentials` (`0021:14`), `project_build_runners` (`0022:37`), and `application_installation_secrets` (`0036:92`, protected by `0037:219-232`). KV keys `mfa_pending:${userId}` (600s) and `oauth_exchange:${hash}` (120s) exist in `auth.ts`. | `verifyAllEncryptedSecrets()` and `rotateAllEncryptedSecrets()` scan all **17 D1 tables (24 pairs)** fail-closed (`listRowsStrict`), skip `[CONSUMED]`/`[REVOKED]`/`[QUARANTINED]` sentinels cleanly, bind `organization_id` on `cloudflare_turnstile_configs`, update only allowed columns on `application_installation_secrets`, and `retireLegacyD1AutoKey()` aborts unless `verifiedTables.length === 17 && ok`. Keep `ENCRYPTION_KEY_PREVIOUS` configured `>= 15m` post-rotation for active KV ciphertexts. |
| **Decisions 1–3 & RBAC Enforcement** | `types.ts:56-130` grants `accounts.read` to `viewer`/`operator` and `accounts.write` to `developer`, whereas `org_admin`/`super_admin` hold admin authority (`hasMinRole`, `hasDelegatedAccessLevel`). | Decision 1: explicit admin promotion, no auto-failover. Decision 2: unify `/api/accounts/oauth/*` onto `cloudflare_oauth_connections`. Decision 3: sanitized sibling visibility gated by `hasMinRole(auth.role, 'org_admin') && requirePermission('accounts.read') && hasDelegatedAccessLevel(auth, ['admin'])`; promotion gated by `requireVerifiedEmail('sensitive') && requirePermission('accounts.write') && hasMinRole(auth.role, 'org_admin') && hasDelegatedAccessLevel(auth, ['admin'])` (or `'accounts.promote'`). |
| **Auth Cleanup Cron Coverage** | `auth-cleanup.ts:87-226` omits `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending`. | Step 4 & Step 6 add `(expires_at, consumed_at)` indexes; Phase 1F-B adds bounded cleanup jobs for all three tables. |
| **Migration & Bootstrap Parity** | `d1-bootstrap.ts:4-43` registers 38 `REQUIRED_MIGRATIONS`; `scripts/migrate-d1.ts:139-163` enforces 1:1 parity + `inspectMigrationSqlSafety()`. | `0039_*.sql` must be added to `REQUIRED_MIGRATIONS` (count `39`) and mirrored in `performBootstrap()` using strict `*_new` + `_mig0039_*` rules. |

---

## 9. Updated Test Prerequisites

Before Migration 0039 and Phase 1F-B may pass cutover, the Vitest + `LocalD1Database` test suite must cover and pass:

1. **Migration Safety, Index Preservation & Dirty-DB Rebuild Suite (`TC-MIG-01`..`03`):**
   - `TC-MIG-01`: `REQUIRED_MIGRATIONS.length === 39`, `inspectMigrationSqlSafety()` returns `[]`, fresh (`0001`->`0039`) and dirty incremental (`0001`->`0038`->`0039`) upgrades leave `0` `_mig*`/`*_new` tables and `0` `PRAGMA foreign_key_check` violations.
   - `TC-MIG-02`: Assert `sqlite_master` (`type = 'index'`) retains all recreated indexes (`idx_oauth_states_hash`, `idx_oauth_states_expires`, `idx_oauth_states_target_conn`, `idx_oauth_states_target_acct`, `idx_cf_oauth_pending_org`, `idx_cf_oauth_pending_cleanup`, `idx_cf_oauth_pending_target_acct`, `idx_cf_oauth_pending_target_conn`, `idx_cf_accounts_org_id`, `idx_cf_oauth_conn_org_id`, `idx_cf_oauth_conn_accts_primary_acct`).
   - `TC-MIG-03`: Dirty seed covering polymorphic/cross-org `oauth_states`, malformed `cloudflare_oauth_pending.accounts_json`, disconnected primary accounts, `'partial'`/`'unknown_omitted'`, invalid JSON scope arrays, missing/denied `permission_probe_json`, and historical `authorized_account_ids_json` -> run Steps 1–11 twice consecutively; verify idempotency, `[QUARANTINED]` states, `workers_read_verified = 0`, `needs_user_attention = 1`, and zero dropped accounts.
2. **Tenant Isolation & Composite Trigger Suite (`TC-ISO-01`..`02`):**
   - `TC-ISO-01`: Cross-org inserts into `cloudflare_oauth_connection_accounts`, `oauth_states`, and `cloudflare_oauth_pending` fail with `FOREIGN KEY constraint failed`; cross-flow `oauth_states` writes fail `CHECK`.
   - `TC-ISO-02`: Parent deletes on `cloudflare_accounts` and `cloudflare_oauth_connections` clear only `target_account_id` / `target_connection_id` without violating `organization_id NOT NULL`.
3. **Primary Insertion, Promotion & Cascade Suite (`TC-PRI-01`..`04`):**
   - `TC-PRI-01`: Direct `INSERT` or `UPDATE` of `cloudflare_accounts.oauth_connection_id` without a backing active primary junction row aborts; clearing `oauth_connection_id = NULL` while primary link exists aborts; `is_primary_for_account = 1` with `link_status IN ('disconnected','revoked','superseded')` aborts via `CHECK`.
   - `TC-PRI-02`: Verify every refactored write path (`accounts` callback/confirm, `integrations` callback without `subject_id` overwrite, `quick-connect`, `POST /token`, `bulk-import`, `PATCH`, `broker` conversion, `select-connection`) obeys the 6-step sequence cleanly.
   - `TC-PRI-03`: `DELETE FROM users WHERE id = ownerA` cascades cleanly, nulls `cloudflare_accounts.oauth_connection_id`, preserves `cloudflare_accounts` + 21 downstream tables, and leaves sibling connections intact.
   - `TC-PRI-04`: `DELETE FROM cloudflare_accounts` skips upstream `cf.revokeOAuthToken` when shared sibling links remain active on `oauth_connection_id`.
4. **Refresh Lease, Conditional Renewal & Failure Matrix Suite (`TC-LCK-01`..`05`):**
   - `TC-LCK-01`: Concurrent `resolveAccountToken`, `/integrations/cloudflare/refresh`, and `/accounts/:id/quick-connect` issue **1** `/oauth2/token` HTTP call; waiters receive winner's token or `409 OAUTH_REFRESH_IN_PROGRESS` after `10s`.
   - `TC-LCK-02`: Upstream `> 12s` fake-timer abort triggers `AbortController`, preserves ciphertexts as `'error'`, issues **0** retries, logs `refresh_ambiguous_failure`; HTTP `401` marks `'expired'`; `failClosed` preserves ciphertexts as `'error'` + `422`.
   - `TC-LCK-03`: Simulate `< 15s` remaining TTL before probe and before Step 7 commit -> verify `extendRefreshLease(+45s)` executes synchronously (and aborts `409 OAUTH_REFRESH_LEASE_LOST` with 0 writes when `changes === 0`).
   - `TC-LCK-04`: Stalled holder past `+45s` TTL or mid-refresh `/disconnect`/`/revoke` -> Step 7 `batchResults[last].meta.changes === 0`, zero rows mutated.
   - `TC-LCK-05`: Verify post-crash rotation loss: simulated timeout after upstream single-use rotation preserves old ciphertexts as `'error'`, and subsequent refresh transitions deterministically to `'expired'` on `invalid_grant`.
5. **RBAC, Cleanup & 17-Table Encryption Rotation Suite (`TC-RBAC-01`, `TC-ENC-01`, `TC-CLN-01`):**
   - `TC-RBAC-01`: `viewer`, `operator`, `developer`, and non-`'admin'` delegated callers receive `403` on sibling visibility and `POST /api/accounts/:id/select-connection`; `org_admin`/`super_admin` succeed with zero ciphertext exposure and full audit logging.
   - `TC-ENC-01`: Populate all **17 D1 tables (24 pairs)** (including `project_git_triggers.encrypted_github_token`, `cloudflare_turnstile_configs`, `application_installation_secrets` under `0037` triggers, `[CONSUMED]`/`[REVOKED]`/`[QUARANTINED]` sentinels), verify `17/17` pass under primary key alone, and confirm SQL error injection on 1 table blocks `retireLegacyD1AutoKey()` fail-closed.
   - `TC-CLN-01`: `cleanupExpiredAuthRecords()` prunes expired/consumed `cloudflare_oauth_pending`, `broker_oauth_states`, and `broker_oauth_pending` rows using bounded batches.

---

## 10. Remaining Risks

1. **No Cross-System 2PC Between Cloudflare `/oauth2/token` and D1 (`[UNVERIFIED ASSUMPTION]`):** If Cloudflare rotates a single-use refresh token right before a `12s` socket timeout, isolate kill, or lease expiration before Step 7 commits, that refresh token is spent upstream and requires one user reauthorization cycle once the next refresh receives `invalid_grant`.
2. **Ephemeral KV Ciphertexts During Key Rotation (`[VERIFIED FACT]`):** `mfa_pending:${userId}` (`600s` TTL) and `oauth_exchange:${hash}` (`120s` TTL) in `APP_KV` are outside D1 rotation; operators must keep `ENCRYPTION_KEY_PREVIOUS` active for at least `15 minutes` after rotating primary keys before removing it.
3. **D1 Subrequest / Batch Quotas During Step 10 Reconciler (`[UNVERIFIED ASSUMPTION]`):** Large organizations must run the mandatory Step 10 TypeScript reconciler in cursor-paginated batches (`LIMIT 50` per step) to stay safely inside Cloudflare Workers D1/CPU invocation quotas.
4. **D1 SQL Atomicity Boundary on `*_new` Migration Rebuilds (`[STATIC DESIGN ANALYSIS]`):** Because `DISABLE_RUNTIME_MIGRATIONS = "true"` in production (`wrangler.toml`), Migration 0039 must be applied in a controlled pre-traffic maintenance window so an interrupted rebuild before Step 5 cleanly fails closed without leaving unrenamed `*_new` tables behind.

---

## 11. Final Go/No-Go Verdict

- **Migration 0039 Design Audit Verdict:** **`PASS` (Design Internally Consistent & Ready for Phase 1F-B Implementation)**
- **Acceptance Criteria Evaluation:**
  - **Finding 1 Resolved:** `B.0.1` Sections 5, 6, 7, 10, 14, and 16 are unified onto the single canonical 11-step execution sequence (Section 5), with Step 1 creating reconciliation tables prior to Step 3/4 quarantine logging, Step 2 creating parent composite unique indexes before Step 3/4 composite FKs, Steps 3–4 recreating all pre-existing (`0001`/`0008`/`0013`) and new indexes cleanly, Step 5 validating parity via valid SQLite `CHECK (ok = 1)` assertions before dropping `_mig0039_*` tables, Step 6 adding `scope_discrepancy_summary_json` consistently across connections/accounts/junction links, and Step 8–9 preserving `CHECK` + trigger invariants.
  - **Finding 2 Resolved:** The exact 6-step primary insertion and promotion contract is specified and cross-checked against all 11 route, conversion, disconnect, revoke, delete, and `DELETE FROM users` cascade paths, identifying every existing query that would abort under `0039` triggers.
  - **Finding 3 Resolved:** Lease renewal is unambiguously specified as conditional synchronous `extendRefreshLease()` checks when remaining TTL `< 15_000 ms` (not a periodic background heartbeat), backed by an exact `45s` timing budget, complete 6-scenario failure handling, and an explicit statement that exactly-once upstream refresh is not guaranteed.
  - **Implementation Gate:** Actual Phase 1F-B cutover remains gated on implementing the refactored handlers, `d1-bootstrap.ts` parity (`39` migrations), `encryption-rotation.ts` (17 tables), `auth-cleanup.ts`, Step 10 reconciler, and passing every suite in **Section 9**.
