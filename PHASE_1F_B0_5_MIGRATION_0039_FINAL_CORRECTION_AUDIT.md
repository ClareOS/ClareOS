# Phase 1F-B.0.5 — Migration 0039 Final Correction Audit

**Document Status:** Read-Only Design Correction Audit (`B.0.5`) — **Design & Audit Artifact Only**
**Repository Inspection Baseline:** Direct inspection of `migrations/0001_initial.sql` through `migrations/0038_cloudflare_oauth_permissions.sql`, `src/`, `tests/`, `scripts/migrate-d1.ts`, `PHASE_1F_B0_3_MIGRATION_0039_FINAL_BLOCKER_AUDIT.md` (`B.0.3`), and `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md` (`B.0.4`)
**Execution & Mutation Boundary:** Zero application code, test, migration (`0001`–`0038`), schema, bootstrap, config, or database mutations performed. Proposed Migration `0039` has **not** been created or executed. No Phase 1F-B implementation authorization is inferred or acted upon.

---

## Legend of Epistemic Tags

- `[VERIFIED FACT]` — Directly observed in existing repository source files, migrations `0001`–`0038`, tests, `B.0.3`, `B.0.4`, or in-memory SQLite verification during this audit.
- `[PROPOSED CORRECTION]` — Unimplemented architectural, SQL, TypeScript, or test specification defined in this audit to resolve verified defects before requesting Phase 1F-B implementation approval.
- `[UNVERIFIED ASSUMPTION]` — Runtime operational or staging-scale behavior that cannot be proven statically from repository inspection and requires Phase 1F-B execution verification.

---

## 1. Executive Summary

`[VERIFIED FACT]` Inspection of `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md` (`B.0.4`) against `src/runtime/d1-sqlite.ts`, `src/worker/routes/accounts.ts`, `src/worker/routes/broker.ts`, `src/worker/services/broker-installation.ts`, `src/worker/services/encryption-rotation.ts`, `src/worker/services/auth-cleanup.ts`, and all 38 SQL migrations (`0001`–`0038`) confirmed **two outstanding defects in `B.0.4`**:

1. **Track A — Pending OAuth Concurrency & Intra-Batch Self-Invalidation Defect (`CRIT-A1` / `CRIT-A2` / `CRIT-A3`):**
   - `B.0.4:883` specifies consuming and wiping `cloudflare_oauth_pending` (`SET consumed_at = ?, encrypted_access_token = '[CONSUMED]'`) as **Step 1** inside `DB.batch()`, while simultaneously keeping `pendingGuard` (`WHERE EXISTS (... consumed_at IS NULL ...)`) on subsequent `DB.batch()` statements. Because `DB.batch()` executes statements sequentially inside a single SQLite `BEGIN IMMEDIATE` transaction (`src/runtime/d1-sqlite.ts:192-215`), Step 1's uncommitted write immediately causes every subsequent `pendingGuard` to evaluate to `FALSE`, yielding a **consumed/wiped pending row with zero persisted accounts or connections**.
   - Furthermore, both `POST /api/accounts/oauth/confirm` (`accounts.ts:2144-2456`) and `POST /api/accounts/broker/oauth/confirm` (`broker.ts:1660-1874`) currently decrypt and run external Cloudflare HTTP probes *before* claiming the pending row; `broker.ts:1775-1860` burns `broker_oauth_pending` *before* decryption and runs un-batched per-account writes inside a `for` loop (`upsertBrokerCloudflareAccount`), risking permanent partial writes; and neither flow implements the `0039` 6-step junction lifecycle (`cloudflare_oauth_connections` + `cloudflare_oauth_connection_accounts`) or clears `access_token_iv`/`refresh_token_iv` upon consumption.

2. **Track B — Encrypted Inventory Count & Coverage Contradiction (`HIGH-B1` / `HIGH-B2`):**
   - `B.0.4:35, 64, 944` asserts **"17 encrypted D1 tables / 24 ciphertext/IV pairs"**, repeating an earlier count error from `B.0.3:57`, while `B.0.4` Section 7 Item 7 (`:944`) itself enumerates **28 pairs** across those 17 tables.
   - Exhaustive programmatic verification of all 102 D1 tables created across `migrations/0001`–`0038` proves the exact authoritative D1 encrypted inventory is **17 tables, 28 ciphertext columns, 28 IV columns (28 valid ciphertext/IV pairs)**, plus **2 transient KV encrypted key prefixes** (`mfa_pending:${userId}` and `oauth_exchange:${sha256Hex(exchangeCode)}`). Currently, `src/worker/services/encryption-rotation.ts:160-526` covers only **8 tables (11 pairs)** and omits **9 full tables + 1 column on `project_git_triggers` (`encrypted_github_token`) = 17 missing pairs**.
   - Code verification also uncovered critical unaddressed sentinel discrepancies: `broker_installations` deactivation (`broker-installation.ts:1012-1013`) sets `installation_secret_iv = '[REVOKED]'` (non-empty IV sentinel), `broker_oauth_states:1343` / `broker-installation.ts:1037-1048` / `broker.ts:1795` write `[CONSUMED]`/`[REVOKED]` without clearing IVs, `user_oauth_states` sets `consumed_at` without scrubbing ciphertext, and `broker_oauth_pending.scope_grant_status` enforces `CHECK (scope_grant_status IN ('full', 'partial', 'unknown_omitted'))` (`0014:77`), meaning copying direct OAuth's `scope_grant_status = 'unknown_unconfirmed'` quarantine update (`B.0.4:834`) onto `broker_oauth_pending` (`B.0.4:885`) would fail with a SQLite `CHECK` error.

`[PROPOSED CORRECTION]` This audit resolves both findings completely and **authoritatively supersedes** `B.0.4` §5.3–5.4 (`:815-823, 883-885`) and `B.0.4`'s `"24 pairs"` label (`:35, 64, 944`):
- **Track A Resolution:** Adopts **Approach 2 — Durable Lease Claim (`PENDING -> CLAIMED -> CONSUMED | QUARANTINED | EXPIRED -> PURGED`) + Claim-Fenced Final `DB.batch()`** across both `cloudflare_oauth_pending` and `broker_oauth_pending`. Exclusive lease acquisition (`claim_id`, `claimed_at`, `claim_expires_at`, `claim_attempts`) occurs before decryption and external HTTP probes; recoverable rejections (`400`/`404`/`409 CLOUDFLARE_ACCOUNT_MISMATCH`/`409 OAUTH_DOWNGRADE_BLOCKED`) release the claim without burning tokens; the final commit `DB.batch()` executes all 6-step junction/connection/account/audit mutations **before** the terminal `CLAIMED -> CONSUMED` pending transition, with every side-effect statement SQL-fenced by `EXISTS (... claim_id = :claimId AND claim_expires_at > :commitNowIso ...)`.
- **Track B Resolution:** Publishes the authoritative **17-table / 28-pair** D1 inventory contract (`ENCRYPTED_D1_INVENTORY`), separates KV transient ciphertexts and excluded hash/key tables, defines exact sentinel normalization & fail-closed retirement rules, and reconciles all cross-track dependencies (including protecting active `CLAIMED` rows from premature rotation or cleanup).

- **Final Audit Verdict:** **`PASS — READY TO REQUEST PHASE 1F-B IMPLEMENTATION APPROVAL`** *(with the `B.0.5` Track A protocol, Track B 17-table/28-pair contract, and Track C/D corrections explicitly binding as the superseding specification over `B.0.4` §5.3–5.4 and the `"24 pairs"` count).*

---

## 2. Repository & Baseline Verification

### 2.1 Git & Workspace Integrity Baseline
- `[VERIFIED FACT]` **Git Repository Limitation:** Execution of `ls -la` / git inspection in `/app/applet` confirmed **no `.git` directory exists** (`ls: cannot access '.git': No such file or directory`). Consequently, commit history, branches, `git diff`, and prior git tags cannot be audited from repository metadata; all findings rest solely on direct inspection of the files present on disk.
- `[VERIFIED FACT]` **Migration Count & Parity:** `migrations/` contains **38** SQL files (`0001_initial.sql` through `0038_cloudflare_oauth_permissions.sql`), matching the **38** entries in `REQUIRED_MIGRATIONS` (`src/worker/d1-bootstrap.ts:4-43`) verified via `scripts/migrate-d1.ts:139-148`.
- `[VERIFIED FACT]` **Existing Audit Documents Present:** `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md`, `PHASE_1F_B0_1_MIGRATION_0039_DESIGN_CORRECTIONS.md`, `PHASE_1F_B0_2_MIGRATION_0039_FINAL_DESIGN_AUDIT.md`, `PHASE_1F_B0_3_MIGRATION_0039_FINAL_BLOCKER_AUDIT.md`, and `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md` exist cleanly; **no `0039_*.sql` file exists** in `migrations/`.

### 2.2 D1 SQLite Execution & Safety Baseline
- `[VERIFIED FACT]` **`LocalD1Database.batch()` Transaction Semantics (`src/runtime/d1-sqlite.ts:192-215`):**
  - Wraps statements in `BEGIN IMMEDIATE` ... sequential `stmt.run()` / `stmt.all()` ... `COMMIT`, executing `ROLLBACK` **only inside `catch (err)` when SQLite throws an error**.
  - A DML statement matching **0 rows** (`meta.changes === 0`) **does NOT throw** and **does NOT roll back earlier statements** in the batch.
- `[VERIFIED FACT]` **Migration Safety Validator (`scripts/migrate-d1.ts:12-87`):**
  - `inspectMigrationSqlSafety()` rejects `TRUNCATE TABLE`, `ALTER TABLE ... DROP COLUMN`, `PRAGMA foreign_keys = OFF/0/false`, `CREATE TABLE IF NOT EXISTS` on `_mig*` or `*_new`, `INSERT OR IGNORE INTO *_new`, `INSERT OR IGNORE INTO ... FROM _mig*`, and standalone `DROP TABLE` outside a full `CREATE *_new -> INSERT -> DROP -> RENAME` rebuild.
  - Ephemeral `_mig0039_*` staging tables must be created (without `IF NOT EXISTS`) and dropped within the same migration file.
- `[VERIFIED FACT]` **SQLite `ALTER TABLE ... ADD COLUMN` Multi-Column `CHECK` Support:** Verified directly in-memory against Node `v22.23.5` `node:sqlite` (`DatabaseSync` SQLite 3.x): adding columns sequentially via `ALTER TABLE ... ADD COLUMN` with a `CHECK (...)` referencing previously existing or previously added columns is valid SQLite DDL and rejects violating updates at runtime, provided the `CHECK` expression only references columns already present at that `ALTER` step and existing rows satisfy it.

### 2.3 Pending OAuth & Encryption Baseline Counts
- `[VERIFIED FACT]` **Total D1 Tables Scanned:** **102 distinct table names** parsed across `migrations/0001_initial.sql`–`0038_cloudflare_oauth_permissions.sql` (including 4 historical `_mig*` staging tables and `application_templates_new` created/renamed in `0034`).
- `[VERIFIED FACT]` **Authoritative Encrypted Column Count (`0001`–`0038`):** Exactly **28 ciphertext columns** and **28 IV columns** across **17 D1 tables**.
- `[VERIFIED FACT]` **Existing Encryption Rotation Coverage (`src/worker/services/encryption-rotation.ts:160-526`):** Covers **8 D1 tables** and **11 ciphertext/IV pairs**; uses fail-open `listRowsSafe()` (`:118-128`) catching SQL errors as `[]`.

---

## 3. Track A Audit — Current Pending OAuth Implementation vs. B.0.4

### 3.1 Verified Baseline Trace of Pending OAuth Flows (`[VERIFIED FACT]`)

1. **Direct Pending Creation (`handleOAuthCallback`, `accounts.ts:1732-1875`):**
   - When `oauth_states.select_accounts === 1`, evaluates `baseResolution` (failing closed on `downgradeBlocked` `:1740-1770` or `failClosed` `:1772-1796`), encrypts `access_token` and optional `refresh_token`, builds `{ accounts, scopeMetadata }` JSON, and inserts into `cloudflare_oauth_pending` (`expires_at = +10m`).
2. **Direct Pending Inspection (`GET /api/accounts/oauth/pending/:token`, `accounts.ts:2075-2142`):**
   - Queries `cloudflare_oauth_pending WHERE token_hash = ? AND organization_id = ? AND user_id = ?`. Checks `consumed_at` and `expires_at` (`404`), then calls `parsePendingAccountsPayload(row.accounts_json)` (`:818-847`), which catches `JSON.parse` errors and returns `{ accounts: [], scopeMetadata: null }`, and defaults missing `scopeMetadata` to `'provider_confirmed_full'` / `'provider_explicit'` / `true` / `false` (`:2104-2107`).
3. **Direct Pending Confirmation (`POST /api/accounts/oauth/confirm`, `accounts.ts:2144-2456`):**
   - Captures `nowIso = new Date().toISOString()` (`:2153`), pre-reads `cloudflare_oauth_pending` (`:2154-2158`), parses `accounts_json` fail-open (`:2181`), validates `targetAccountId` (`:2198-2221`, returning `409 CLOUDFLARE_ACCOUNT_MISMATCH` without modifying pending row — required by `tests/cbiv-broker-hardening.test.ts:1290-1330`), runs `evaluateOAuthCloudflareAccountScope()` (`:2231-2242`), rejects `downgradeBlocked` (`409 OAUTH_DOWNGRADE_BLOCKED` without burning pending row — required by `tests/cloudflare-oauth-permissions.test.ts:3477-3520`), decrypts `encrypted_access_token` (`:2278`, returning `500` on error without quarantining), runs `prepareOAuthCloudflareAccountMutation()` (`:2306` -> external `cf.listWorkerScripts` `:1136` + `probeAccountPermissions` `:1142` for each account), and executes `DB.batch()` (`:2328-2339`) containing:
     - Statements `0..N-1`: `cloudflare_accounts` `UPDATE` or `INSERT ... SELECT` gated by `pendingGuard` checking `consumed_at IS NULL AND expires_at > nowIso` (with stale `nowIso` from `:2153`, AND writing `oauth_connection_id = NULL` directly at `:1014, 1184`).
     - Statement `N`: `UPDATE cloudflare_oauth_pending SET consumed_at = ?, encrypted_access_token = '[CONSUMED]', encrypted_refresh_token = NULL WHERE id = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND expires_at > ?` (also binding stale `nowIso`, and NOT clearing `access_token_iv` or `refresh_token_iv`).
   - Checks `batchResults[N].meta.changes === 1` (`:2370-2373`), returning `404` if `0`, and runs `recordAuditLog` *outside* `DB.batch()` (`:2395, 2423`).
4. **Broker Pending Creation & Inspection (`broker.ts:1487-1544`, `1608-1658`):**
   - Inserts into `broker_oauth_pending` (`target_account_id` hardcoded `NULL` at `:1498`, `expires_at = +10m`).
   - `GET /api/accounts/broker/oauth/pending/:token` (`:1608-1658`) parses `granted_scopes_json`, `missing_scopes_json`, and `accounts_json` with fail-open `parseArr` returning `[]`.
5. **Broker Pending Confirmation (`POST /api/accounts/broker/oauth/confirm`, `broker.ts:1660-1874`):**
   - Pre-reads `broker_oauth_pending` (`:1699-1704`), verifies active installation (`resolveInstallationCredentials`, `:1719`), checks `selectedCfAccountIds` and `targetAccountId` mismatch (`409`, required by `tests/cbiv-broker-hardening.test.ts:1197-1256`), then executes standalone `UPDATE broker_oauth_pending SET consumed_at = ? ... RETURNING *` (`:1775-1782`), decrypts (`:1789`), executes a second standalone `UPDATE broker_oauth_pending SET encrypted_access_token = '[CONSUMED]', encrypted_refresh_token = NULL WHERE id = ?` (`:1794-1798`, leaving IVs intact), and loops `for (const acct of chosenAccounts)` (`:1831-1860`) calling `upsertBrokerCloudflareAccount()` (`:252-421`), which executes non-batched per-account HTTP probes + individual `UPDATE`/`INSERT` queries on `cloudflare_accounts` (writing `oauth_connection_id = NULL` directly at `:307`).

### 3.2 Track A Defect Findings

#### Finding `CRIT-A1`: B.0.4 Intra-Batch Step-1 Consumption Self-Invalidates `pendingGuard`
- **Severity:** **Critical**
- **Evidence:** `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md:815-823, 883`; `src/runtime/d1-sqlite.ts:192-215`.
- **Technical Impact:** `[VERIFIED FACT]` `B.0.4:883` instructs implementers to make `UPDATE cloudflare_oauth_pending SET consumed_at = ?, encrypted_access_token = '[CONSUMED]', ...` **Step 1** inside `DB.batch()` *"plus `pendingGuard` on every `DB.batch()` statement"*. Inside D1's single serialized transaction, Statement 1 makes `consumed_at` non-NULL and sets `encrypted_access_token = '[CONSUMED]'`. Every subsequent statement's `pendingGuard` (`WHERE EXISTS (SELECT 1 FROM cloudflare_oauth_pending WHERE ... consumed_at IS NULL AND encrypted_access_token NOT IN ('[CONSUMED]','[QUARANTINED]'))`) immediately evaluates to `FALSE` (`0` rows written), **destroying the pending OAuth grant while creating zero connections, zero junction links, and zero accounts**, yet still returning `consumeChanges === 1`! Moreover, placing Step 1 first without `pendingGuard` fails in the reverse direction: because `changes === 0` does not trigger SQLite rollback (`d1-sqlite.ts:197-214`), un-fenced follow-up statements would still run.
- **Required Correction:** `[PROPOSED CORRECTION]` Replace `B.0.4:815-823, 883` with Track A Approach 2 (§4): acquire a durable exclusive lease (`PENDING -> CLAIMED` with `claim_id`, `claimed_at`, `claim_expires_at`) **before** decryption/HTTP probes, and inside the final commit `DB.batch()`, execute all fenced side-effect statements (`0..k-1`) **before** the terminal `CLAIMED -> CONSUMED` pending update (`k`).
- **Verification Method:** Unit/integration tests simulating concurrent `/confirm`, lease expiry, mid-batch failure, and `changes === 0` guard failure (`TC-PND-01`..`TC-PND-04`).

#### Finding `CRIT-A2`: Non-Atomic Burn-Before-Work & Loop Partial Writes in Broker Pending Confirm
- **Severity:** **Critical**
- **Evidence:** `src/worker/routes/broker.ts:1775-1860, 252-421`; `tests/cbiv-broker-hardening.test.ts:1197-1256`.
- **Technical Impact:** `[VERIFIED FACT]` `broker.ts:1775-1782` marks `broker_oauth_pending.consumed_at` *before* calling `decryptSecretWithEnv()` (`:1789`), then issues an un-fenced second `UPDATE` (`:1794-1798`) leaving `access_token_iv`/`refresh_token_iv` intact, and then runs sequential non-batched HTTP probes + `UPDATE`/`INSERT` queries in a `for` loop (`:1831-1860`). Any decryption throw, HTTP exception, Cloudflare/installation revocation race, or D1 error on account `2` of `3` leaves account `1` committed while `broker_oauth_pending` is permanently `[CONSUMED]` and unrecoverable (`404` on retry). Additionally, `:307` writes `oauth_connection_id = NULL` directly, which will abort under Migration `0039` Trigger `9.4` (`B.0.2:1005-1020`).
- **Required Correction:** `[PROPOSED CORRECTION]` Bring `broker.ts` (`GET`/`POST /api/accounts/broker/oauth/pending|confirm` and `upsertBrokerCloudflareAccount`) onto the exact same claim-lease + single claim-fenced `DB.batch()` protocol as direct OAuth (§4), validating `accounts_json` / scope arrays strictly via Zod, verifying installation status inside both pre-probe and final commit `DB.batch()`, performing all Cloudflare HTTP probes before building batch statements, omitting direct `oauth_connection_id` writes on `UPDATE` (with `NULL` on `INSERT`), and clearing all pending token/IV fields atomically at the end of `DB.batch()`.
- **Verification Method:** Multi-account failure-injection and concurrent confirm tests on `broker_oauth_pending` (`TC-PND-05`, `TC-PND-06`).

#### Finding `HIGH-A3`: Unclaimed Pre-Batch Window, Stale `nowIso`, Post-Batch `failClosed`, and Un-Cleared IVs in Direct OAuth Confirm
- **Severity:** **High**
- **Evidence:** `src/worker/routes/accounts.ts:1014, 1130-1157, 1184, 2153-2439`.
- **Technical Impact:** `[VERIFIED FACT]`
  1. Concurrent `POST /api/accounts/oauth/confirm` requests both pass pre-read `:2154`, both decrypt tokens, and both execute duplicate outbound Cloudflare HTTP calls (`:1136, 1142`) before racing on `DB.batch()`.
  2. `nowIso` captured at `:2153` before HTTP probes is reused in `pendingGuard` (`:2325`) and the final pending `UPDATE` (`:2334`), letting a confirmation succeed after `expires_at` elapses during slow upstream calls.
  3. `accounts.ts:2332` leaves `access_token_iv` and `refresh_token_iv` non-cleared when scrubbing to `[CONSUMED]`.
  4. `accounts.ts:2283-2291` returns HTTP `500` on decryption failure instead of quarantining (`422 PENDING_DECRYPT_FAILED`).
  5. `accounts.ts:1014, 1184` directly writes `oauth_connection_id = NULL`, which aborts under `0039` Trigger `9.4`; and `:2328` omits `cloudflare_oauth_connections` creation and the 6-step `cloudflare_oauth_connection_accounts` junction lifecycle (`B.0.2` §3.2).
  6. `accounts.ts:2394-2421` handles `failClosed` *after* `DB.batch()` already consumed the pending row, and `:2423` emits the success audit log outside the atomic transaction.
- **Required Correction:** `[PROPOSED CORRECTION]` Apply §4 protocol cleanly: acquire `CLAIMED` lease before decryption/HTTP calls; evaluate `failClosed` before final persistence (note: `handleOAuthCallback` already rejects `failClosed` before inserting into `cloudflare_oauth_pending` at `:1772`, and `/confirm` should reject `failClosed` or non-downgrade cleanly without violating junction invariants); bind `commitNowIso` freshly at `DB.batch()` time; implement the 6-step junction lifecycle (`cloudflare_oauth_connections` + `cloudflare_oauth_connection_accounts` + `cloudflare_accounts`); include the success `audit_logs` insert inside `DB.batch()` fenced by the claim predicate; and clear `access_token_iv = ''`, `refresh_token_iv = NULL` atomically at statement `k`.
- **Verification Method:** `TC-PND-01`..`TC-PND-08`.

#### Finding `MED-A4`: `broker_oauth_pending` `CHECK` Constraint Collision With Direct Quarantine Defaults
- **Severity:** **Medium**
- **Evidence:** `migrations/0014_central_broker_integration.sql:77`; `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md:834, 885`.
- **Technical Impact:** `[VERIFIED FACT]` `broker_oauth_pending.scope_grant_status` has `CHECK (scope_grant_status IN ('full', 'partial', 'unknown_omitted'))` (`0014:77`). `B.0.4:885` asks to apply identical quarantine SQL (`B.0.4:826-838`), which writes `scope_grant_status = 'unknown_unconfirmed'` (`:834`). Executing that on `broker_oauth_pending` would fail with `CHECK constraint failed`.
- **Required Correction:** `[PROPOSED CORRECTION]` On `broker_oauth_pending` quarantine updates (both runtime and any Step 6 backfill), set `scope_grant_status = 'unknown_omitted'` (valid under `0014:77`), while on `cloudflare_oauth_pending` use `scope_grant_status = 'unknown_unconfirmed'`, `scope_response_provenance = 'unknown'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1`.
- **Verification Method:** Broker runtime quarantine test (`TC-PND-06`).

---

## 4. Track A Authoritative Design — Atomic Pending OAuth Claim & Consumption Protocol

### 4.1 Evaluation of Architectural Alternatives (`[PROPOSED CORRECTION]`)

| Option | Mechanism | Concurrency & Probe Isolation | D1 Transaction Compatibility | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Approach 1** | Single atomic `DB.batch()` with side effects fenced by `consumed_at IS NULL` FIRST, and `UPDATE pending -> [CONSUMED]` LAST | Duplicate decrypts & parallel outbound Cloudflare HTTP calls on concurrent `/confirm`; unprotected probe window | Valid *only* if `UPDATE` is strictly LAST, but leaves HTTP probes unclaimed and cannot fence against claim hijack | **Rejected** (insufficient concurrency & probe protection) |
| **Approach 2** | **Durable Lease Claim (`PENDING -> CLAIMED`) via inline `claim_id`/`claim_expires_at` + Claim-Fenced Final `DB.batch()` (`CLAIMED -> CONSUMED`)** | Strictly **1** winner decrypts and executes Cloudflare HTTP probes; concurrent callers fail fast (`409 OAUTH_CONFIRM_IN_PROGRESS`); stale claims recover after `30s` TTL | 100% native D1 `BEGIN IMMEDIATE` + conditional `UPDATE ... RETURNING *`; zero extra tables; zero `pendingGuard` self-invalidation | **SELECTED (Authoritative)** |
| **Approach 3** | Durable Object per pending ID / organization serializing `/confirm` | Serializes callers if DO is reachable | Over-engineered for Migration `0039`: requires new DO class, Wrangler bindings, state reconciliation, and risks D1/DO split-brain | **Rejected** |
| **Approach 4** | Separate `oauth_pending_claims` lock table + `DB.batch()` | Same claim semantics as Approach 2 | Adds extra join, extra FKs, and orphan claim-row cleanup overhead compared to inline columns matching `0015` `refresh_lock_id` | **Rejected** (Approach 2 is simpler and atomic on 1 row) |

### 4.2 Authoritative Schema Additions for Track A (`[PROPOSED CORRECTION]`)

Applied to **`cloudflare_oauth_pending_new`** (Migration 0039 Step 4) and **`broker_oauth_pending`** (Migration 0039 Step 6 `ALTER TABLE`):

- **Claim columns:**
  - `claim_id TEXT`
  - `claimed_at TEXT`
  - `claim_expires_at TEXT`
  - `claim_attempts INTEGER NOT NULL DEFAULT 0`
- **Indexes:**
  - `CREATE INDEX IF NOT EXISTS idx_cf_oauth_pending_claim ON cloudflare_oauth_pending(claim_id, claim_expires_at);`
  - `CREATE INDEX IF NOT EXISTS idx_broker_oauth_pending_claim ON broker_oauth_pending(claim_id, claim_expires_at);`
- **`CHECK` Invariants (enforced in `CREATE TABLE cloudflare_oauth_pending_new` and sequentially on `ALTER TABLE broker_oauth_pending ADD COLUMN ...`):**
  1. **Claim tuple integrity:** Either `(claim_id IS NULL AND claimed_at IS NULL AND claim_expires_at IS NULL)` OR `(claim_id IS NOT NULL AND claimed_at IS NOT NULL AND claim_expires_at IS NOT NULL AND consumed_at IS NULL AND quarantined_at IS NULL)`.
  2. **Terminal quarantine integrity (direct pending):** Either `(quarantined_at IS NULL AND quarantine_reason IS NULL)` OR `(quarantined_at IS NOT NULL AND quarantine_reason IS NOT NULL AND consumed_at IS NOT NULL AND claim_id IS NULL AND encrypted_access_token = '[QUARANTINED]' AND access_token_iv = '' AND encrypted_refresh_token IS NULL AND refresh_token_iv IS NULL AND scope_grant_status = 'unknown_unconfirmed' AND scope_response_provenance = 'unknown' AND scope_confirmed_by_provider = 0 AND needs_user_attention = 1)`.
  3. **Terminal quarantine integrity (broker pending):** Identical except substituting `scope_grant_status = 'unknown_omitted'` (`0014:77` `CHECK` compatibility).

### 4.3 Complete 6-State Machine (`[PROPOSED CORRECTION]`)

| State | Authoritative DB Predicate | Allowed Outbound Transitions | Redeemable / Decryptable? | Retention & Cleanup Rule |
| :--- | :--- | :--- | :--- | :--- |
| **`PENDING`** | `consumed_at IS NULL AND quarantined_at IS NULL AND claim_id IS NULL AND expires_at > :now` | -> `CLAIMED` (`/confirm` lease acquisition)<br>-> `QUARANTINED` (0039 Step 4 or malformed/corrupt detection)<br>-> `EXPIRED` (clock `>= expires_at`) | **Yes** (`GET /pending`, `POST /confirm`) | Kept until `expires_at <= :now` |
| **`CLAIMED`** | `consumed_at IS NULL AND quarantined_at IS NULL AND claim_id IS NOT NULL AND claim_expires_at > :now AND expires_at > :now` | -> `CONSUMED` (final commit `DB.batch()` by claim holder)<br>-> `PENDING` (claim released on recoverable `400`/`404`/`409` or transient probe failure, or claim TTL `claim_expires_at <= :now` expires)<br>-> `QUARANTINED` (`PENDING_DECRYPT_FAILED` by claim holder)<br>-> `EXPIRED` (`expires_at <= :now`) | **Only by holder of `claim_id`**; token ciphertext **preserved** until terminal transition! | Protected from `auth-cleanup` AND `encryption-rotation` updates while `claim_expires_at > :now` |
| **`QUARANTINED`** | `quarantined_at IS NOT NULL AND quarantine_reason IS NOT NULL AND consumed_at IS NOT NULL AND claim_id IS NULL AND encrypted_access_token = '[QUARANTINED]' AND access_token_iv = '' AND encrypted_refresh_token IS NULL AND refresh_token_iv IS NULL` | -> `PURGED` (retention sweep after `7d`) | **NEVER** (`409 PENDING_OAUTH_QUARANTINED` or `422`) | Retained `>= 7 days`, then purged without deleting `oauth_reconciliation_issues` |
| **`CONSUMED`** | `consumed_at IS NOT NULL AND quarantined_at IS NULL AND claim_id IS NULL AND encrypted_access_token IN ('[CONSUMED]', '[REVOKED]') AND access_token_iv = '' AND encrypted_refresh_token IS NULL AND refresh_token_iv IS NULL` | -> `PURGED` (retention sweep after `24h`) | **NEVER** (`404` on sequential replay / `409 PENDING_OAUTH_ALREADY_CONSUMED` or `404` — see §4.4 note) | Retained `24h` (or immediate if `expires_at <= :now` past grace), then purged |
| **`EXPIRED`** | `consumed_at IS NULL AND quarantined_at IS NULL AND expires_at <= :now` (even if an orphaned `claim_id` remained from a crash) | -> `PURGED` (retention sweep) | **NEVER** (`404`/`410` fail-closed) | Purged in bounded `500`-row batches once `expires_at <= :now` |
| **`PURGED`** | Row deleted from `cloudflare_oauth_pending` / `broker_oauth_pending` | *(Terminal)* | **NEVER** | Secret-free `oauth_reconciliation_issues` rows remain preserved |

### 4.4 Ordered Claim-Validate-Prepare-Commit Protocol (`[PROPOSED CORRECTION]`)

**Lease Constant:** `PENDING_CLAIM_TTL_MS = 30_000` (`30s`), renewed at most once before final commit if `< 8_000ms` remains (using bounded `12s`/`6s` HTTP probe timeouts so total single-confirm budget fits well inside Cloudflare Worker CPU/subrequest budgets).

1. **Step 1 — Pre-Check & Terminal State Discrimination (`SELECT *`):**
   - Look up by `(token_hash, organization_id, user_id)`.
   - If missing -> `404`.
   - If `row.quarantined_at !== null` -> `409 PENDING_OAUTH_QUARANTINED`.
   - If `row.consumed_at !== null` -> return `404` (`code: 'PENDING_OAUTH_ALREADY_CONSUMED'`) — preserving existing sequential-replay contract in `tests/cloudflare-oauth-permissions.test.ts:3544`, while concurrent losers seeing active `claim_id` get `409 OAUTH_CONFIRM_IN_PROGRESS`.
   - If `row.expires_at <= nowIso` -> `404` (`code: 'PENDING_OAUTH_EXPIRED'`).

2. **Step 2 — Structural Payload Validation (Before Claiming):**
   - Validate `accounts_json` (and for broker: `granted_scopes_json`, `missing_scopes_json`, `requested_scopes_json`, `requested_capabilities_json`) with strict Zod (`B.0.4:845-871`).
   - On failure -> run atomic quarantine update (`WHERE id = ? AND organization_id = ? AND quarantined_at IS NULL AND consumed_at IS NULL`) + insert secret-free `oauth_reconciliation_issues` + `recordAuditLog` -> return **`422 PENDING_OAUTH_PAYLOAD_INVALID`**.

3. **Step 3 — Atomic Claim Acquisition (`PENDING -> CLAIMED` or Stale Claim Takeover):**
   ```sql
   -- [DESIGN ONLY] Direct OAuth Pending Claim (identical structure for broker_oauth_pending)
   UPDATE cloudflare_oauth_pending
      SET claim_id = :claimId,
          claimed_at = :claimNowIso,
          claim_expires_at = :claimExpiresIso,
          claim_attempts = claim_attempts + 1
    WHERE token_hash = :tokenHash
      AND organization_id = :orgId
      AND user_id = :userId
      AND consumed_at IS NULL
      AND quarantined_at IS NULL
      AND expires_at > :claimNowIso
      AND encrypted_access_token NOT IN ('[CONSUMED]', '[QUARANTINED]', '[REVOKED]')
      AND (claim_id IS NULL OR claim_expires_at <= :claimNowIso)
   RETURNING *;
   ```
   - If `null` returned -> re-SELECT status by `(token_hash, organization_id, user_id)`:
     - Active non-expired claim (`claim_id IS NOT NULL AND claim_expires_at > nowIso`) -> **`409 OAUTH_CONFIRM_IN_PROGRESS`** (caller may retry after short delay; zero duplicate decrypts or HTTP calls executed!).
     - Quarantined -> **`409 PENDING_OAUTH_QUARANTINED`**.
     - Consumed -> **`409 PENDING_OAUTH_ALREADY_CONSUMED`** (or `404` if matching existing replay test — note in Track D: concurrency test `TC-PND-02` expects winner `201` and concurrent loser `409`, while post-commit sequential replay returns `404` matching `cloudflare-oauth-permissions.test.ts:3544`).
     - Expired/missing -> **`404`**.

4. **Step 4 — Claim-Held Validation, Decryption & Read-Only External Probes (`try { ... }`):**
   - **Recoverable Selection / Target / Downgrade Checks:**
     - Check `chosenAccounts.length > 0` (`400`), `targetAccountId` existence (`404`) and `cf_account_id` match (`409 CLOUDFLARE_ACCOUNT_MISMATCH`), broker active installation (`resolveInstallationCredentials({ requireVerified: true, expectedInstallationId, expectedOrigin })`), and `evaluateOAuthCloudflareAccountScope` (`409 OAUTH_DOWNGRADE_BLOCKED`).
     - If ANY of these recoverable checks fail -> **release claim immediately** (`UPDATE ... SET claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL WHERE id = ? AND organization_id = ? AND claim_id = ? AND consumed_at IS NULL AND quarantined_at IS NULL`) and return the error. Pending row remains intact (`consumed_at IS NULL`) for user retry (`tests/cbiv-broker-hardening.test.ts:1239-1256`, `tests/cloudflare-oauth-permissions.test.ts:3507-3520`).
   - **Token Decryption:**
     - Call `decryptSecretWithEnv()` on `encrypted_access_token` (and `encrypted_refresh_token` if present).
     - If decryption throws -> transition **`CLAIMED -> QUARANTINED`** (`WHERE id = ? AND organization_id = ? AND claim_id = ? AND consumed_at IS NULL AND quarantined_at IS NULL`), setting `claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL, quarantined_at = ?, quarantine_reason = 'PENDING_DECRYPT_FAILED', consumed_at = ?, encrypted_access_token = '[QUARANTINED]', access_token_iv = '', encrypted_refresh_token = NULL, refresh_token_iv = NULL` + insert secret-free `oauth_reconciliation_issues` -> return **`422 PENDING_OAUTH_DECRYPT_FAILED`**.
   - **Read-Only Cloudflare Probes:**
     - Run bounded-timeout (`12s`/`6s`) `cf.listWorkerScripts` and `probeAccountPermissions` across `chosenAccounts`.
     - If an unexpected infrastructure error throws -> release claim in `catch` (`WHERE id = ? AND claim_id = ? AND consumed_at IS NULL AND quarantined_at IS NULL`) and return `502`/`500` without consuming pending row.
   - **Pre-Commit Lease Check / Extension:**
     - If `new Date(claimedRow.claim_expires_at).getTime() - Date.now() < 8_000`, run `extendPendingClaimLease()`:
       ```sql
       UPDATE cloudflare_oauth_pending
          SET claim_expires_at = :newClaimExpiresIso
        WHERE id = :pendingId AND organization_id = :orgId AND claim_id = :claimId
          AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > :nowIso;
       ```
     - If `changes !== 1`, abort with **`409 OAUTH_CONFIRM_LEASE_LOST`** without executing `DB.batch()`.

5. **Step 5 — Final Atomic Commit `DB.batch()` (`CLAIMED -> CONSUMED`) with 6-Step Junction Lifecycle:**
   - Capture fresh **`commitNowIso = new Date().toISOString()`** immediately before building `DB.batch()`.
   - Define the **Claim-Fencing Guard CTE/Predicate** used on **every** mutation statement `0..k-1`:
     ```sql
     -- [DESIGN ONLY] Claim-fencing predicate for direct pending confirm (and broker pending confirm + active installation)
     EXISTS (
       SELECT 1 FROM cloudflare_oauth_pending p
       WHERE p.id = :pendingId
         AND p.organization_id = :orgId
         AND p.user_id = :userId
         AND p.claim_id = :claimId
         AND p.claim_expires_at > :commitNowIso
         AND p.consumed_at IS NULL
         AND p.quarantined_at IS NULL
         AND p.expires_at > :commitNowIso
         AND p.encrypted_access_token NOT IN ('[CONSUMED]', '[QUARANTINED]', '[REVOKED]')
     )
     ```
     *(For `broker_oauth_pending` when `creds.source === 'database'`, append `AND EXISTS (SELECT 1 FROM broker_installations bi WHERE bi.installation_id = :instId AND bi.status = 'verified' AND bi.revoked_at IS NULL AND bi.deactivated_by IS NULL AND bi.rotation_state != 'recovery_required')` so an installation deactivation racing with `/confirm` aborts zero-writes in the same transaction!)*
   - **Exact Statement Order in `DB.batch()`:**
     - **Direct OAuth (`/api/accounts/oauth/confirm`) — 6-Step Junction Lifecycle (`B.0.2` §3.2):**
       1. **`cloudflare_accounts` (`INSERT ... SELECT ... FROM (SELECT 1) WHERE NOT EXISTS (...) AND <claimFence>` or `UPDATE ... WHERE id = ? AND organization_id = ? AND <claimFence>`)**: Insert new account rows with **`oauth_connection_id = NULL`** (or update existing non-`oauth_connection_id` columns only — **omitting `oauth_connection_id` from `SET`** so `0039` Trigger `9.4` permits it; `UPDATE` MUST also pass fresh `key_version`, updated tokens, and provenance fields). *Note:* Use `INSERT ... SELECT ... FROM (SELECT 1) WHERE <claimFence>` rather than raw `ON CONFLICT` after `WHERE` to avoid SQLite UPSERT grammar ambiguity.
       2. **`cloudflare_oauth_connections`**: Create or resolve target `(organization_id, user_id, subject_id/subject_email, redirect_uri)` connection via `UPDATE ... WHERE <claimFence>` or `INSERT ... SELECT ... FROM (SELECT 1) WHERE NOT EXISTS (...) AND <claimFence>`, encrypting/copying `encAccess`/`encRefresh` and conservative provenance fields.
       3. **`cloudflare_oauth_connection_accounts` (Demote prior primary links):** `UPDATE cloudflare_oauth_connection_accounts SET is_primary_for_account = 0, updated_at = :commitNowIso WHERE organization_id = :orgId AND cloudflare_account_id IN (...) AND is_primary_for_account = 1 AND <claimFence>`.
       4. **`cloudflare_oauth_connection_accounts` (Upsert new non-primary link):** Insert (`is_primary_for_account = 0`, `link_status = 'active'` or `'error'`, `workers_read_verified`) or update matching `(connection_id, cloudflare_account_id)` fenced by `<claimFence>`.
       5. **`cloudflare_oauth_connection_accounts` (Promote chosen link to primary):** `UPDATE cloudflare_oauth_connection_accounts SET is_primary_for_account = 1, updated_at = :commitNowIso WHERE organization_id = :orgId AND connection_id = :connId AND cloudflare_account_id IN (...) AND <claimFence>` -> Trigger `9.3` automatically syncs `cloudflare_accounts.oauth_connection_id = :connId`!
       6. **`audit_logs` (Atomic Audit Row):** `INSERT INTO audit_logs (...) SELECT ..., :commitNowIso FROM (SELECT 1) WHERE <claimFence>` (with `sanitizeAuditDetails` & zero secrets).
       7. **LAST Statement (`stmt_k`) — Terminal Pending Consumption & Scrub:**
          ```sql
          UPDATE cloudflare_oauth_pending
             SET consumed_at = :commitNowIso,
                 claim_id = NULL,
                 claimed_at = NULL,
                 claim_expires_at = NULL,
                 encrypted_access_token = '[CONSUMED]',
                 access_token_iv = '',
                 encrypted_refresh_token = NULL,
                 refresh_token_iv = NULL
           WHERE id = :pendingId
             AND organization_id = :orgId
             AND user_id = :userId
             AND claim_id = :claimId
             AND claim_expires_at > :commitNowIso
             AND consumed_at IS NULL
             AND quarantined_at IS NULL
             AND expires_at > :commitNowIso;
          ```
     - **Broker OAuth (`/api/accounts/broker/oauth/confirm`):**
       - Broker accounts remain `connection_origin = 'broker'`, `oauth_connection_id = NULL` (`0039` Trigger `9.4` blocks non-null `oauth_connection_id` on `connection_origin = 'broker'`).
       - Steps inside `DB.batch()`:
         1. For every `acct` in `chosenAccounts`: `INSERT ... SELECT ... FROM (SELECT 1) WHERE <claimFence + activeBrokerFence>` (with `oauth_connection_id = NULL`) or `UPDATE cloudflare_accounts SET ... WHERE id = ? AND organization_id = ? AND LOWER(cf_account_id) = LOWER(?) AND <claimFence + activeBrokerFence>` (**omitting `oauth_connection_id`** on `UPDATE` so Trigger `9.4` does not fire; or if converting a previously direct OAuth account to broker, first demote its primary junction link in `cloudflare_oauth_connection_accounts` (`is_primary_for_account = 0, link_status = 'superseded'`) inside the same `DB.batch()`, letting Trigger `9.3` clear `oauth_connection_id = NULL` automatically before updating `connection_origin = 'broker'`!).
            *(Note: That direct-to-broker conversion check resolves Track E Item 1 inside broker `/confirm` too!)*
         2. Atomic `audit_logs` `INSERT ... SELECT ... FROM (SELECT 1) WHERE <claimFence + activeBrokerFence>`.
         3. **LAST Statement (`stmt_k`):** Same terminal `CLAIMED -> CONSUMED` update on `broker_oauth_pending` (clearing `claim_id = NULL`, `claimed_at = NULL`, `claim_expires_at = NULL`, `encrypted_access_token = '[CONSUMED]'`, `access_token_iv = ''`, `encrypted_refresh_token = NULL`, `refresh_token_iv = NULL`).
   - **Post-Batch Verification:**
     - Check `batchResults[batchStatements.length - 1].meta.changes === 1`.
     - If `changes !== 1`: because every prior statement `0..k-1` carried `<claimFence>`, **0 rows were mutated anywhere in the database** (`0` accounts, `0` connections, `0` junction links, `0` audit logs); return **`409 OAUTH_CONFIRM_LEASE_LOST`**.
     - If `DB.batch()` throws (e.g., transient SQLite error or trigger `RAISE(ABORT)`): `LocalD1Database.batch()` / D1 rolls back the entire transaction cleanly; release claim in `catch` (`WHERE id = ? AND claim_id = ? AND consumed_at IS NULL AND quarantined_at IS NULL`) and return `500`, preserving the pending selection for retry!

---

## 5. Track A Concurrency, Failure & Crash Recovery Matrix

`[PROPOSED CORRECTION]` Every failure and race scenario across both `cloudflare_oauth_pending` and `broker_oauth_pending`:

| # | Scenario | Racing / Failure Point | Exact DB Guard & State Transition | Outcome & HTTP Response | Zero-Leak / Zero-Split-Brain Proof |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **Simultaneous `POST /confirm` on same pending token** | Request A & B arrive concurrently | Only A acquires `claim_id = A` (`RETURNING *` succeeds for A, returns `null` for B) | A executes probes + commits `201`; B re-selects active `claim_id` and returns **`409 OAUTH_CONFIRM_IN_PROGRESS`** (or `404`/`409` if A already finished) | **1** decrypt, **1** CF probe set, **0** duplicate accounts/connections |
| **2** | **Caller A stalls past `30s` `claim_expires_at`; Caller B steals lease and commits first** | A resumes after B already ran `CLAIMED -> CONSUMED` | A's `DB.batch()` checks `claim_id = A AND claim_expires_at > commitNowIso AND consumed_at IS NULL`; every statement `0..k` matches `0` rows | A gets `consumeChanges === 0`, returns **`409 OAUTH_CONFIRM_LEASE_LOST`**; B's committed state (`201`) untouched | Even without `ROLLBACK` on `changes === 0`, `<claimFence>` guarantees **0 rows mutated by A** |
| **3** | **Crash / isolate kill *during* `CLAIMED` HTTP probes (before `DB.batch()`)** | Worker killed by CPU limit / isolate restart while `claim_id` set | Tokens (`encrypted_access_token`, IVs) remain intact during `CLAIMED`; after `30s`, `claim_expires_at <= now` | User retries `POST /confirm` after `claim_expires_at`; Step 3 overwrites `claim_id` (`claim_attempts + 1`) and succeeds (`201`) | Pending OAuth grant is **not** lost; no zombie permanent lock |
| **4** | **Mid-batch SQL error / trigger abort on multi-account confirm (3 accounts)** | Account #2 violates `UNIQUE`/trigger inside `DB.batch()` | D1 / `LocalD1Database.batch()` executes `ROLLBACK` on thrown error; `catch` releases `claim_id` (`WHERE id = ? AND claim_id = ?`) | Returns **`500 OAUTH_CONFIRM_PERSISTENCE_FAILED`**; Accounts #1–#3 **0% written**; pending row returns to `PENDING` for retry | Zero partial account commits (fixes `broker.ts:1831-1860` loop bug!) |
| **5** | **Pending row expires (`expires_at <= now`) while Claimed caller runs slow HTTP probes** | Clock crosses `expires_at` before `DB.batch()` starts | `<claimFence>` checks `p.expires_at > :commitNowIso` using fresh `commitNowIso` (fixing stale `nowIso` bug at `accounts.ts:2153`) | Statements `0..k` match `0` rows; caller gets `409`/`410`, zero rows persisted; `auth-cleanup` sweeps expired row | Eliminates expiry-straddling confirmation commits |
| **6** | **Disconnect / broker deactivation / quarantine races between Step 3 (Claim) and Step 5 (`DB.batch()`)** | Admin deactivates `broker_installation`, or target `cloudflare_account` is deleted (`Trigger 9.1` nulls/deletes), or row quarantined | Broker `<activeBrokerFence>` sees `bi.status = 'revoked'`, or `targetRow` no longer matches; `0` statements match `<claimFence>` | Commit batch writes **0** rows; returns `403`/`409`; deactivated broker installation never mints `'connected'` accounts | Same-transaction SQL fencing closes TOCTOU between installation check (`:1719`) and commit |
| **7** | **Recoverable `409` (`CLOUDFLARE_ACCOUNT_MISMATCH` / `OAUTH_DOWNGRADE_BLOCKED`)** | User picks wrong target account or attempts scope downgrade | Step 4 releases claim (`claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL WHERE id = ? AND claim_id = ?`) | Returns **`409`**, pending row stays `PENDING` with tokens intact; subsequent valid retry returns **`201`** | Preserves existing behavior required by `cbiv-broker-hardening.test.ts:1239` & `cloudflare-oauth-permissions.test.ts:3507` |
| **8** | **Corrupt ciphertext (`decryptSecretWithEnv` fails) or malformed `accounts_json`** | Tampered/corrupt DB payload discovered at `GET` or `POST` | Transitions row atomically to `QUARANTINED` (`[QUARANTINED]`, `''`, `NULL`, `claim_id = NULL`) + secret-free `oauth_reconciliation_issues` | Returns **`422`** (`409` on any subsequent access); never decrypts or returns `200 OK` | Prevents crash loops and forensic secret leaks |

---

## 6. Track B Audit — Inventory Discrepancy Analysis (`17` Tables / `24` vs. Actual Fields)

### 6.1 Root-Cause Explanation of `"24"` vs. `"28"` (`[VERIFIED FACT]`)

- `B.0.3:57` introduced the phrase **`"all 17 encrypted tables (24 encrypted fields)"`**, and `B.0.4:35, 64, 944` carried forward **`"17 tables / 24 pairs"`** as a label.
- Yet `B.0.4` Section 7 Item 7 (`:944`) itself lists every column explicitly:
  `1 (users) + 3 (cloudflare_accounts) + 1 (oauth_states) + 1 (worker_bindings) + 2 (worker_proxy_mappings) + 2 (project_git_triggers) + 1 (alert_webhooks) + 1 (user_oauth_states) + 2 (cloudflare_oauth_pending) + 4 (broker_installations) + 2 (broker_oauth_states) + 2 (broker_oauth_pending) + 2 (cloudflare_oauth_connections) + 1 (cloudflare_turnstile_configs) + 1 (ai_provider_credentials) + 1 (project_build_runners) + 1 (application_installation_secrets)` = **28 pairs**.
- Programmatic scan across all 102 tables in `migrations/0001`–`0038` confirms **0 orphaned IV columns**, **0 un-IV'd encrypted columns**, **28 ciphertext columns**, **28 IV columns**, and **17 encrypted D1 tables**.
- Thus, **`"24"` is strictly a counting typo** in `B.0.3` and `B.0.4`. The authoritative count is **17 D1 tables / 28 ciphertext-IV pairs** (plus **2 transient KV encrypted key prefixes**).

### 6.2 Coverage Delta Audit (`encryption-rotation.ts` Current vs. Actual)

#### Finding `HIGH-B1`: `encryption-rotation.ts` Misses 17 Ciphertext/IV Pairs Across 10 Tables
- **Severity:** **High**
- **Evidence:** `src/worker/services/encryption-rotation.ts:160-526`; `migrations/0001`–`0038`.
- **Technical Impact:** `[VERIFIED FACT]` `verifyAllEncryptedSecrets()` (`:130-270`) and `rotateAllEncryptedSecrets()` (`:285-535`) currently scan only **8 tables / 11 pairs**:
  - Covered (`8 tables, 11 pairs`): `users` (`1`), `cloudflare_accounts` (`3`), `oauth_states` (`1`), `worker_bindings` (`1`), `worker_proxy_mappings` (`2`), `project_git_triggers.encrypted_webhook_secret` (`1`), `alert_webhooks` (`1`), `user_oauth_states` (`1`).
  - Missing (`9 full tables + 1 partial table column = 17 pairs`): `project_git_triggers.encrypted_github_token` (`1`, added in `0018:21-22`), `cloudflare_oauth_pending` (`2`), `broker_installations` (`4`), `broker_oauth_states` (`2`), `broker_oauth_pending` (`2`), `cloudflare_oauth_connections` (`2`), `cloudflare_turnstile_configs` (`1`), `ai_provider_credentials` (`1`), `project_build_runners` (`1`), `application_installation_secrets` (`1`).
  - Because `retireLegacyD1AutoKey()` (`:544-598`) calls `verifyAllEncryptedSecrets(primaryOnlyEnv)` before deleting `_wm_system_secrets.auto_encryption_key` / KV `system:auto_encryption_key`, retiring the legacy key today would **silently orphan credentials in all 17 un-scanned columns**!
- **Required Correction:** `[PROPOSED CORRECTION]` Drive `verifyAllEncryptedSecrets()`, `rotateAllEncryptedSecrets()`, `retireLegacyD1AutoKey()`, Migration `0039` Step 11 assertions, and `tests/f01-encryption.test.ts` from a single exported **`ENCRYPTED_D1_INVENTORY`** array containing all **17 tables / 28 pairs** (§9), returning `tableCount: 17` and `pairCount: 28` in reports and refusing retirement unless `verifiedTables === 17 && verifiedPairs === 28 && ok === true`.
- **Verification Method:** Drift test asserting `ENCRYPTED_D1_INVENTORY` matches every `*_encrypted`/`encrypted_*`/`*_iv` column across `migrations/*.sql` (`TC-ENC-01`), plus full 17-table/28-pair rotation & retirement test (`TC-ENC-02`).

#### Finding `HIGH-B2`: Fail-Open `listRowsSafe()` & Unhandled Sentinel/IV Mismatches
- **Severity:** **High**
- **Evidence:** `src/worker/services/encryption-rotation.ts:118-128, 139-140, 221-235, 306, 453-470, 564-582`; `src/worker/services/broker-installation.ts:1012-1049`; `src/worker/routes/broker.ts:1343, 1795`; `src/worker/routes/accounts.ts:2332`.
- **Technical Impact:** `[VERIFIED FACT]`
  1. `listRowsSafe()` (`encryption-rotation.ts:118-128`) swallows any D1 query/schema error as `[]`, allowing `verifyAllEncryptedSecrets()` to return `ok: true` and `retireLegacyD1AutoKey()` to delete `_wm_system_secrets.auto_encryption_key` even when a table query failed!
  2. `checkCell()` (`:140`) and `reencryptCell()` (`:306`) silently `return` when `ciphertext` is present and `iv` is `NULL`/empty (or vice versa) on every table *except* `oauth_states` (`:224, 459`) — letting corrupt single-half pairs silently pass verification!
  3. Sentinels exist without pairing checks or consistent IV clearing across `broker_installations` (`iv = '[REVOKED]'` at `broker-installation.ts:1013`), `broker_oauth_states` (`[CONSUMED]` at `broker.ts:1343` & `[REVOKED]` at `broker-installation.ts:1037-1038` with non-empty IVs), `broker_oauth_pending` (`[CONSUMED]` at `broker.ts:1795` & `[REVOKED]` at `broker-installation.ts:1047` with non-empty IVs), and `cloudflare_oauth_pending` (`[CONSUMED]` at `accounts.ts:2332` with non-empty IVs).
- **Required Correction:** `[PROPOSED CORRECTION]` Replace `listRowsSafe()` with fail-closed `listRowsStrict()` (no swallowed SQL errors); fail closed on any half-populated pair (`(ciphertext && !iv) || (!ciphertext && iv)`) unless explicitly matching an allowlisted sentinel + state predicate (§8, §9); validate sentinels per pair rule; and normalize stale non-empty IVs on valid terminal sentinels cleanly (`''` on `oauth_states`/`broker_oauth_states`/`cloudflare_oauth_pending`/`broker_oauth_pending`; `'[REVOKED]'` -> normalize to `''` or accept `'[REVOKED]'` when `status = 'revoked' && revoked_at IS NOT NULL` on `broker_installations.installation_secret_*` — wait: check `broker-installation.ts:374-377`, which checks `!row.installation_secret_encrypted || !row.installation_secret_iv || row.installation_secret_encrypted === '[REVOKED]'`! If `installation_secret_iv` were normalized to `''`, `!row.installation_secret_iv` ALREADY rejects it as revoked (`403 BROKER_SECRET_REVOKED`), AND keeping `'[REVOKED]'` or normalizing to `''` are both compatible, though accepting `iv IN ('[REVOKED]', '')` during verification on revoked `broker_installations` avoids unnecessary writes to inactive installations!).
- **Verification Method:** SQL-error injection failure test + half-populated pair + corrupt sentinel + legacy non-empty-IV normalization tests (`TC-ENC-03`, `TC-ENC-04`, `TC-ENC-05`).

#### Finding `LOW-B3`: Latent Column-Name Mismatch in `sites-apps-service.ts:1684` (Verified Side-Finding)
- **Severity:** **Low** (Non-0039 runtime bug discovered during Track B scan)
- **Evidence:** `src/worker/services/sites-apps-service.ts:1684` (`SELECT enabled, site_key, encrypted_secret FROM cloudflare_turnstile_configs`) vs. `migrations/0020_phase2b_security_center.sql:7-8` (`encrypted_secret_key`, `secret_key_iv`).
- **Technical Impact:** `[VERIFIED FACT]` `sites-apps-service.ts:1684` selects `encrypted_secret` instead of `encrypted_secret_key` on `cloudflare_turnstile_configs`. Does not affect Migration `0039` or the `17/28` count, because `0020:7-8` establishes the true column names (`encrypted_secret_key`, `secret_key_iv`), which `src/integrations/cloudflare/turnstile/index.ts:72` queries correctly.
- **Required Correction:** Document for Phase 1F-B / Phase 2 cleanup (`SELECT ... encrypted_secret_key`); `ENCRYPTED_D1_INVENTORY` MUST use `encrypted_secret_key` / `secret_key_iv`.
- **Verification Method:** Column parity test against `migrations/0020_phase2b_security_center.sql`.

---

## 7. Track B Authoritative Encrypted-Data Inventory Table

### 7.1 Authoritative D1 Inventory — All 17 Tables & 28 Ciphertext/IV Pairs (`[VERIFIED FACT]` schema + `[PROPOSED CORRECTION]` targets)

| # | Table | Orig. Migration | PK Column | Pair # | Ciphertext Column | IV Column | `key_version` Col? | `updated_at` Col? | Allowed Non-Ciphertext Nullability / Sentinels | Currently in `encryption-rotation.ts`? | Special Handling / Triggers |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | `users` | `0001` | `id` | **1** | `mfa_secret_encrypted` | `mfa_secret_iv` | No | Yes | Nullable (`NULL/NULL` when MFA disabled) | **Covered** (Verify & Rotate) | Rotate updates cipher/IV/`updated_at` only |
| **2** | `cloudflare_accounts` | `0001` | `id` | **2** | `encrypted_api_token` | `api_token_iv` | Yes | Yes | Nullable (`NULL/NULL` for OAuth/cleared) | **Covered** | May be `[REVOKED]` if scrubbed; reject bare `[REVOKED]` without `status IN ('revoked','disconnected')` |
| **2** | `cloudflare_accounts` | `0001` | `id` | **3** | `encrypted_access_token` | `access_token_iv` | Yes | Yes | Nullable (`NULL/NULL` for API token/error/disconnected) | **Covered** | Shared `key_version` across all 3 pairs on row |
| **2** | `cloudflare_accounts` | `0001` | `id` | **4** | `encrypted_refresh_token` | `refresh_token_iv` | Yes | Yes | Nullable (`NULL/NULL` when absent/revoked) | **Covered** | `refresh_token` may be `NULL` even when `access_token` exists |
| **3** | `oauth_states` | `0001` | `id` | **5** | `code_verifier_encrypted` | `code_verifier_iv` | No | No | Required non-null; `[CONSUMED]` or `[QUARANTINED]` ONLY when `consumed_at IS NOT NULL` | **Covered** | Normalize legacy `[CONSUMED]` non-empty IV -> `''`; fail on unconsumed missing cipher/IV (`0039` Step 3 rebuild) |
| **4** | `worker_bindings` | `0001` | `id` | **6** | `encrypted_value` | `value_iv` | Yes | Yes | Nullable (`NULL/NULL` for non-secret bindings using `plain_value`) | **Covered** | Only rotate rows where `encrypted_value IS NOT NULL` or `value_iv IS NOT NULL` |
| **5** | `worker_proxy_mappings` | `0004` (`0002`) | `id` | **7** | `jwt_secret_encrypted` | `jwt_secret_iv` | No | Yes | Nullable (`NULL/NULL` when proxy JWT disabled) | **Covered** | — |
| **5** | `worker_proxy_mappings` | `0007` | `id` | **8** | `jwt_prev_secret_encrypted` | `jwt_prev_secret_iv` | No | Yes | Nullable (`NULL/NULL` outside JWT rotation overlap) | **Covered** | Independent pair on same row as #7 |
| **6** | `project_git_triggers` | `0004` | `id` | **9** | `encrypted_webhook_secret` | `webhook_secret_iv` | Yes | Yes | Required non-null (unless both `NULL` on future drafts; currently `NOT NULL` in `0004`) | **Covered** | Shares `key_version` with #10 on same row! |
| **6** | `project_git_triggers` | **`0018`** | `id` | **10** | `encrypted_github_token` | `github_token_iv` | Yes | Yes | Nullable (`NULL/NULL` when PAT omitted) | **MISSING** | **Critical fix:** rotating #9 updates row `key_version`, so #10 MUST rotate in same pass so `key_version` stays consistent! |
| **7** | `alert_webhooks` | `0004` | `id` | **11** | `encrypted_signing_secret` | `signing_secret_iv` | Yes | Yes | Nullable (`NULL/NULL` if unsigned webhook) | **Covered** | — |
| **8** | `user_oauth_states` | `0005` | `id` | **12** | `code_verifier_encrypted` | `code_verifier_iv` | No | No | `NOT NULL`; currently `auth.ts` leaves encrypted value after `consumed_at` is set; allow `[CONSUMED]`/`[QUARANTINED]` ONLY if `consumed_at IS NOT NULL` | **Covered** | Do NOT reject consumed rows that still hold valid AES-GCM ciphertext — verify/rotate them unless sentinel matches `consumed_at IS NOT NULL` |
| **9** | `cloudflare_oauth_pending` | `0013` | `id` | **13** | `encrypted_access_token` | `access_token_iv` | Yes | No | `NOT NULL`; `[CONSUMED]` requires `consumed_at IS NOT NULL AND quarantined_at IS NULL`; `[QUARANTINED]` requires `quarantined_at IS NOT NULL AND consumed_at IS NOT NULL` | **MISSING** | **Skip rotation update while `claim_id IS NOT NULL AND claim_expires_at > now`** (active `CLAIMED` confirm); fail closed on un-paired sentinel or missing IV |
| **9** | `cloudflare_oauth_pending` | `0013` | `id` | **14** | `encrypted_refresh_token` | `refresh_token_iv` | Yes | No | Nullable (`NULL/NULL` when no refresh token or when `[CONSUMED]`/`[QUARANTINED]`) | **MISSING** | Terminal states scrub `encrypted_refresh_token = NULL, refresh_token_iv = NULL` |
| **10** | `broker_installations` | `0014` | `id` | **15** | `installation_secret_encrypted` | `installation_secret_iv` | Yes | Yes | `NOT NULL`; `[REVOKED]` allowed ONLY when `status = 'revoked' AND revoked_at IS NOT NULL` (`iv` may be `'[REVOKED]'` or `''`) | **MISSING** | **Quirk:** `broker-installation.ts:1013` sets `installation_secret_iv = '[REVOKED]'`; do NOT fail or overwrite inactive revoked row unless unpaired |
| **10** | `broker_installations` | `0014` | `id` | **16** | `verification_token_encrypted` | `verification_token_iv` | Yes | Yes | Nullable (`NULL/NULL` post-verification/revocation) | **MISSING** | Shares `key_version` with #15, #17, #18 |
| **10** | `broker_installations` | `0015` | `id` | **17** | `previous_installation_secret_encrypted` | `previous_installation_secret_iv` | Yes | Yes | Nullable (`NULL/NULL` when idle/revoked) | **MISSING** | Used during staged secret rotation |
| **10** | `broker_installations` | `0015` | `id` | **18** | `pending_installation_secret_encrypted` | `pending_installation_secret_iv` | Yes | Yes | Nullable (`NULL/NULL` when idle/revoked) | **MISSING** | Used during staged secret rotation |
| **11** | `broker_oauth_states` | `0014` | `id` | **19** | `nonce_encrypted` | `nonce_iv` | Yes | No | `NOT NULL`; `[CONSUMED]` or `[REVOKED]` allowed ONLY when `consumed_at IS NOT NULL` | **MISSING** | **Quirk:** `broker.ts:1343` & `broker-installation.ts:1037` leave `nonce_iv` non-empty; normalize IV -> `''` on sentinel |
| **11** | `broker_oauth_states` | `0014` | `id` | **20** | `code_verifier_encrypted` | `code_verifier_iv` | Yes | No | `NOT NULL`; `[CONSUMED]` or `[REVOKED]` allowed ONLY when `consumed_at IS NOT NULL` | **MISSING** | Same sentinel + IV normalization rule as #19 |
| **12** | `broker_oauth_pending` | `0014` | `id` | **21** | `encrypted_access_token` | `access_token_iv` | Yes | No | `NOT NULL`; `[CONSUMED]` / `[REVOKED]` / `[QUARANTINED]` rules parallel to #13 | **MISSING** | Skip rotation update while active `CLAIMED`; normalize legacy `[CONSUMED]`/`[REVOKED]` IV -> `''` |
| **12** | `broker_oauth_pending` | `0014` | `id` | **22** | `encrypted_refresh_token` | `refresh_token_iv` | Yes | No | Nullable (`NULL/NULL`) | **MISSING** | Scrubbed to `NULL/NULL` on terminal states |
| **13** | `cloudflare_oauth_connections` | `0017` | `id` | **23** | `encrypted_access_token` | `access_token_iv` | Yes | Yes | Nullable (`NULL/NULL` when `status IN ('disconnected','revoked')` or `[REVOKED]` if scrubbed) | **MISSING** | Parent credential store under `0039`; must stay synchronized with `cloudflare_accounts` |
| **13** | `cloudflare_oauth_connections` | `0017` | `id` | **24** | `encrypted_refresh_token` | `refresh_token_iv` | Yes | Yes | Nullable (`NULL/NULL`) | **MISSING** | Nullable even while access token is active |
| **14** | `cloudflare_turnstile_configs` | `0020` | **`organization_id`** | **25** | `encrypted_secret_key` | `secret_key_iv` | Yes | Yes | Nullable (`NULL/NULL` when disabled/unconfigured) | **MISSING** | **CRITICAL PK QUIRK:** No `id` column (`0020:4`); `WHERE organization_id = ?` (`idColumn: 'organization_id'`) |
| **15** | `ai_provider_credentials` | `0021` | `id` | **26** | `encrypted_secret` | `secret_iv` | Yes | Yes | `NOT NULL` | **MISSING** | `0021:12-13`; reject empty/null |
| **16** | `project_build_runners` | `0022` | `id` | **27** | `encrypted_auth_token` | `auth_token_iv` | Yes | Yes | Nullable (`NULL/NULL` for `local` runner without token) | **MISSING** | `0022:35-36` |
| **17** | `application_installation_secrets` | `0036` | `id` | **28** | `encrypted_value` | `value_iv` | Yes | Yes | `NOT NULL` (`0036:90-91`) | **MISSING** | **TRIGGER QUIRK:** `trg_app_install_secrets_validate_update` (`0037:219-232`) checks `organization_id`/`installation_id` unchanged — rotation `UPDATE` MUST update ONLY `encrypted_value, value_iv, key_version, updated_at WHERE id = ?`! |

**Verified Totals:** **17 D1 tables**, **28 ciphertext columns**, **28 IV columns**, **28 pairs**.
- Tables without `key_version` (**4**): `users`, `oauth_states`, `worker_proxy_mappings`, `user_oauth_states`.
- Tables without `updated_at` (**5**): `oauth_states`, `user_oauth_states`, `cloudflare_oauth_pending`, `broker_oauth_states`, `broker_oauth_pending`.

### 7.2 Transient KV Encrypted Entries (Excluded From D1 Count = `2` Prefixes) (`[VERIFIED FACT]`)

| # | KV Key Pattern | Source Location | TTL | Payload Shape | Rotation Impact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **KV-1** | `mfa_pending:${userId}` | `src/worker/routes/auth.ts:1661-1667` | `600s` (`10 min`) | `JSON({ ciphertext, iv, keyVersion })` | Read-only verification via `ENCRYPTION_KEY_PREVIOUS` overlap window (`>= 15 min`) before dropping old key |
| **KV-2** | `oauth_exchange:${sha256Hex(exchangeCode)}` | `src/worker/routes/auth.ts:3261-3267, 3616, 3693` | `120s` (`2 min`) | `JSON(StoredOAuthExchangeTicket)` with encrypted `orgToken`/`rawToken` | Same `>= 15 min` `ENCRYPTION_KEY_PREVIOUS` overlap window; fail closed on decrypt error |

---

## 8. Track B Exclusions & Special Cases

### 8.1 Explicit Non-Encrypted Exclusions (`[VERIFIED FACT]`)

These tables/columns contain security-sensitive strings, hashes, public keys, or key material and were verified across `migrations/0001`–`0038` as **NOT AES-GCM encrypted pairs**:

1. **`_wm_system_secrets` (`key_value`) & KV `system:auto_encryption_key`:** Raw auto-generated master key material (`src/worker/security.ts:230-234`, `encryption-rotation.ts:60-105`), NOT AES-GCM ciphertext; retired only via `retireLegacyD1AutoKey()`.
2. **One-Way Cryptographic Hashes (`SHA-256` / `PBKDF2`):** `users.password_hash` (`0001`), `sessions.token_hash` & `csrf_token` (`0001`), `password_resets.token_hash` (`0001`), `email_verifications.token_hash` (`0005`), `totp_recovery_codes.code_hash` (`0005`), `organization_invitations.token_hash` (`0005`), `auth_tokens.token_hash` & `otp_hash` (`0013`), `turnstile_used_tokens.token_hash` (`0013`), `agency_client_invitations.token_hash` (`0025`), `oauth_states.state_hash` (`0001`), `user_oauth_states.state_hash` (`0005`), `cloudflare_oauth_pending.token_hash` (`0013`), `broker_oauth_states.state_hash` & `browser_binding_hash` (`0014`), `broker_oauth_pending.token_hash` (`0014`). *(Not decryptable or rotatable via `ENCRYPTION_KEY`.)*
3. **Public Identifiers / Keys / Metadata:** `webauthn_credentials.credential_id` & `public_key_spki` (`0005`, public SPKI key), `webauthn_challenges.challenge` (`0005`, ephemeral random server challenge), `cloudflare_turnstile_configs.site_key` (`0020`, public site key), `project_git_triggers.webhook_token` (`0004`, URL routing token), `user_oauth_accounts` (`0005`, stores provider ID & email only; zero provider tokens).
4. **Non-Secret Bindings & R2 Blobs:** `worker_bindings.plain_value` (`0001`, non-secret vars/bindings when `encrypted_value IS NULL`), `_wm_source_blobs` (`0016`, `key, encoding, content` R2 fallback storage for source snapshots).
5. **Audit & Operational Logs:** `audit_logs.details_json` (must contain 0 secrets via `sanitizeAuditDetails`), `oauth_reconciliation_issues.raw_evidence_json` (secret-free allowlist only).

### 8.2 All 11 Special-Case Handling Rules (`[VERIFIED FACT]` + `[PROPOSED CORRECTION]`)

1. **`cloudflare_turnstile_configs` PK (`organization_id`):** Has **no `id` column** (`0020:4`). Queries and `SecretVerificationFailure.id` MUST use `organization_id` (`idColumn: 'organization_id'`).
2. **`application_installation_secrets` Trigger (`0037:219-232`):** `trg_app_install_secrets_validate_update` permits updates only if `organization_id` and `installation_id` remain identical and valid. Rotation `UPDATE` MUST set **only** `encrypted_value`, `value_iv`, `key_version`, `updated_at` (`WHERE id = ?`).
3. **`project_git_triggers` Dual-Pair Row Versioning:** `encrypted_webhook_secret` (`0004`) and `encrypted_github_token` (`0018`) share one `key_version` column on the same row. Both pairs MUST be inspected and re-encrypted together in the same row `UPDATE` so `key_version` never claims a rotated version while `encrypted_github_token` remains on an older key!
4. **`broker_installations` 4 Pairs & `installation_secret_iv = '[REVOKED]'`:** Deactivation (`broker-installation.ts:1012-1020`) sets `installation_secret_encrypted = '[REVOKED]'` AND `installation_secret_iv = '[REVOKED]'`, `status = 'revoked'`, `revoked_at = ?`, while setting the other 3 nullable secret/token pairs (`verification_token_*`, `previous_installation_secret_*`, `pending_installation_secret_*`) to `NULL/NULL`. Verification MUST accept `installation_secret_encrypted === '[REVOKED]'` with `iv IN ('[REVOKED]', '')` **iff** `status = 'revoked' AND revoked_at IS NOT NULL`, and fail closed otherwise.
5. **`broker_oauth_states` Legacy Un-Cleared IVs:** `broker.ts:1343` and `broker-installation.ts:1037-1038` write `[CONSUMED]` / `[REVOKED]` on both `nonce_encrypted` and `code_verifier_encrypted` without clearing `nonce_iv` / `code_verifier_iv`. Both sentinels are valid **iff** `consumed_at IS NOT NULL`; rotation normalizes stale IVs to `''`.
6. **`broker_oauth_pending` Legacy Un-Cleared IVs & `QUARANTINED`:** `broker.ts:1795` / `broker-installation.ts:1047` write `[CONSUMED]` / `[REVOKED]` on `encrypted_access_token` without clearing `access_token_iv`. Valid `[CONSUMED]`/`[REVOKED]` requires `consumed_at IS NOT NULL AND quarantined_at IS NULL`; valid `[QUARANTINED]` requires `quarantined_at IS NOT NULL AND consumed_at IS NOT NULL`.
7. **`cloudflare_oauth_pending` Pre-0039 vs. Post-0039 Sentinels:** Pre-0039 `accounts.ts:2332` leaves `access_token_iv` non-empty on `[CONSUMED]`; post-0039 clears `access_token_iv = ''`, `encrypted_refresh_token = NULL`, `refresh_token_iv = NULL`. Accept `[CONSUMED]` iff `consumed_at IS NOT NULL AND quarantined_at IS NULL`, `[QUARANTINED]` iff `quarantined_at IS NOT NULL AND consumed_at IS NOT NULL`, and normalize non-empty IV -> `''`.
8. **`oauth_states` Pre-1E & Post-0039 Sentinels:** Accept `[CONSUMED]` and `[QUARANTINED]` iff `consumed_at IS NOT NULL`, normalizing non-empty `code_verifier_iv` -> `''` (`tests/f01-encryption.test.ts:288-507`).
9. **`user_oauth_states` Consumed Ciphertext Preservation:** `auth.ts:3407, 3423` sets `consumed_at` without wiping `code_verifier_encrypted`. Keep verifying/rotating real ciphertexts on consumed rows until deleted by `auth-cleanup`, while also accepting `[CONSUMED]`/`[QUARANTINED]` iff `consumed_at IS NOT NULL`.
10. **Active `CLAIMED` Pending Rows (`claim_id IS NOT NULL`):** While `claim_id IS NOT NULL AND claim_expires_at > now`, an in-flight `/confirm` worker holds `encAccess`/`encRefresh` in memory for copying into `cloudflare_oauth_connections` / `cloudflare_accounts`. Rotation MUST defer/skip re-writing claimed rows (recording `deferredClaimedCount` or failing retirement if any unrotated ciphertext copied to connections still depends on the old key!).
11. **`cloudflare_oauth_connections` & `cloudflare_accounts` Nullable vs. `[REVOKED]`:** Disconnected/revoked rows normally set token+IV pairs to `NULL/NULL`. If `[REVOKED]` sentinel is ever written, allow ONLY when `status IN ('revoked', 'disconnected')` (or `revoked_at IS NOT NULL` on connections). Any half-populated `(ciphertext && !iv) || (!ciphertext && iv)` fails verification closed!

---

## 9. Track B Shared Contract & `encryption-rotation.ts` Specification

### 9.1 Single Machine-Readable Inventory Contract (`[PROPOSED CORRECTION]`)

One declarative registry (`ENCRYPTED_D1_INVENTORY` in `src/worker/services/encryption-inventory.ts` or `encryption-rotation.ts`) drives `verifyAllEncryptedSecrets()`, `rotateAllEncryptedSecrets()`, `retireLegacyD1AutoKey()`, Migration `0039` Step 11 assertions, and Vitest schema-drift tests:

```ts
// [DESIGN ONLY - NOT IMPLEMENTED] Authoritative 17-table / 28-pair registry contract
export type SentinelPolicy =
  | { kind: 'none' }
  | {
      kind: 'state_sentinel';
      allowedSentinels: ReadonlyArray<'[CONSUMED]' | '[QUARANTINED]' | '[REVOKED]'>;
      validateSentinelRow: (row: Record<string, unknown>, sentinel: string) => string | null; // null = valid, string = fail reason
      allowNonEmptyIvOnSentinel?: boolean; // e.g., '[REVOKED]' on broker_installations.installation_secret_iv
      normalizeIvOnRotate?: boolean; // set iv = '' during rotation for stale consumed/revoked rows
    };

export interface EncryptedColumnPairSpec {
  readonly ciphertextColumn: string;
  readonly ivColumn: string;
  readonly requiredWhenActive: boolean; // false for genuinely nullable columns (e.g., refresh_token, api_token)
  readonly sentinelPolicy: SentinelPolicy;
}

export interface EncryptedTableInventorySpec {
  readonly table: string;
  readonly idColumn: 'id' | 'organization_id';
  readonly keyVersionColumn: 'key_version' | null;
  readonly updatedAtColumn: 'updated_at' | null;
  readonly selectExtraColumns: readonly string[]; // e.g. ['consumed_at', 'quarantined_at', 'claim_id', 'claim_expires_at']
  readonly deferRotateIfRowActiveClaim?: boolean; // true for cloudflare_oauth_pending & broker_oauth_pending
  readonly pairs: readonly EncryptedColumnPairSpec[];
}
```

- **Exact Structural Invariants Enforced on `ENCRYPTED_D1_INVENTORY`:**
  1. `ENCRYPTED_D1_INVENTORY.length === 17`
  2. `ENCRYPTED_D1_INVENTORY.reduce((sum, t) => sum + t.pairs.length, 0) === 28`
  3. Schema-drift test parses `migrations/0001`..`0039` + `d1-bootstrap.ts` and asserts **exact equality** between all SQL `*_encrypted`/`encrypted_*`/`*_iv` columns and `ENCRYPTED_D1_INVENTORY` (catching any future migration `0040+` that forgets to update rotation!).

### 9.2 Generic Fail-Closed Scanner, Rotator & Retirement Specification (`[PROPOSED CORRECTION]`)

1. **`listRowsStrict<T>(db, sql)`:** Executes `await db.prepare(sql).all<T>()` with **NO `try/catch` suppression**. Any SQL or missing-table/column failure propagates immediately (recorded in `tableResults` / thrown cleanly) so neither `verifyAllEncryptedSecrets()` nor `retireLegacyD1AutoKey()` can ever mistake a broken query for `0` records.
2. **Pair-State Evaluation Order (Every Table, Every Pair):**
   - Let `ct = row[pair.ciphertextColumn]` and `iv = row[pair.ivColumn]`.
   - **Sentinels First:** If `ct === '[CONSUMED]' || ct === '[QUARANTINED]' || ct === '[REVOKED]'`:
     - If `sentinelPolicy.kind === 'none'` or `!sentinelPolicy.allowedSentinels.includes(ct)` -> **FAIL CLOSED** (`failedRecords.push`).
     - Run `validateSentinelRow(row, ct)`. If error string returned (e.g., `[QUARANTINED]` with `quarantined_at IS NULL`, `[CONSUMED]` with `consumed_at IS NULL`, `[REVOKED]` on `status = 'verified'`) -> **FAIL CLOSED**.
     - If `iv && !allowNonEmptyIvOnSentinel` during `rotateAllEncryptedSecrets` with `normalizeIvOnRotate: true` -> run `UPDATE <table> SET <ivCol> = '' WHERE <idCol> = ?`. Skip decryption/counting as active key material (`skipped += 1`).
   - **Half-Populated / Missing Required Pair Check:**
     - If `(ct && !iv) || (!ct && iv)` -> **FAIL CLOSED** (`Missing ciphertext or IV on partially populated pair`).
     - If `!ct && !iv`: if `pair.requiredWhenActive` -> **FAIL CLOSED** (`Required encrypted credential is empty/null`), else legitimately absent -> skip.
   - **Active Ciphertext (`ct && iv` non-sentinel):**
     - **During `verifyAllEncryptedSecrets()`:** `checkedCount += 1`; parse envelope (`v1` vs `v2`); decrypt via `decryptSecretWithEnv(ct, iv, env)`; catch error -> `failedRecords.push` (redacted).
     - **During `rotateAllEncryptedSecrets()`:** If `spec.deferRotateIfRowActiveClaim && row.claim_id && row.claim_expires_at > now` -> record `deferredActiveClaims += 1`, skip row mutation so in-flight `/confirm` is never corrupted mid-copy; otherwise check `needsRotation(ct, targetVersion, rowKeyVersion, force)`, decrypt, re-encrypt under `primaryKey` + `targetVersion`, and persist **all changed pairs for that row in a single `UPDATE` statement** (`SET <changed pairs>, [key_version = ?], [updated_at = ?] WHERE <idCol> = ?`), touching **only** encryption/version/`updated_at` columns (trigger-safe for `application_installation_secrets`!).
3. **Updated Report & `retireLegacyD1AutoKey()` Contract:**
   - `SecretVerificationReport` adds `verifiedTables: string[]`, `expectedTableCount: 17`, `expectedPairCount: 28`, `tableErrors: Array<{ table: string; error: string }>`. `ok` is `true` **iff** `failedRecords.length === 0 && tableErrors.length === 0 && verifiedTables.length === 17`.
   - `KeyRotationReport` adds `rotatedTables: string[]`, `expectedTableCount: 17`, `expectedPairCount: 28`, `deferredActiveClaims: number`.
   - `retireLegacyD1AutoKey(env)`:
     - Checks `ENCRYPTION_KEY` configured & valid (`validateEncryptionKeyMaterial`).
     - Runs `verifyAllEncryptedSecrets({ ...env, ENCRYPTION_KEY_PREVIOUS: undefined })`.
     - **Refuses retirement** unless `report.ok === true && report.verifiedTables.length === 17 && report.tableErrors.length === 0`.
     - Operators retain `ENCRYPTION_KEY_PREVIOUS` for `>= 15 minutes` for transient KV `mfa_pending` / `oauth_exchange` entries before stripping it in production.

---

## 10. Track C — Cross-Track Dependencies Between Track A and Track B

`[PROPOSED CORRECTION]` Verified direct coupling points between Track A and Track B that MUST stay synchronized in Migration `0039` and Phase 1F-B runtime code:

1. **Sentinel State Taxonomy Alignment:**
   - `PENDING` / `CLAIMED`: hold real AES-GCM ciphertext + non-empty IV (`NOT IN ('[CONSUMED]','[QUARANTINED]','[REVOKED]')`).
   - `CONSUMED`: `consumed_at IS NOT NULL`, `quarantined_at IS NULL`, `claim_id IS NULL`, `encrypted_access_token = '[CONSUMED]'`, `access_token_iv = ''`, `encrypted_refresh_token = NULL`, `refresh_token_iv = NULL`.
   - `QUARANTINED`: `quarantined_at IS NOT NULL`, `quarantine_reason IS NOT NULL`, `consumed_at IS NOT NULL`, `claim_id IS NULL`, `encrypted_access_token = '[QUARANTINED]'`, `access_token_iv = ''`, `encrypted_refresh_token = NULL`, `refresh_token_iv = NULL` (`scope_grant_status = 'unknown_unconfirmed'` on `cloudflare_oauth_pending`; `'unknown_omitted'` on `broker_oauth_pending`).
   - `REVOKED`: `broker_oauth_states` / `broker_oauth_pending` scrubbed on installation deactivation (`broker-installation.ts:1034-1052`) MUST also clear `claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL` and IVs (`''`/`NULL`).
2. **Active `CLAIMED` Protection Across Both `encryption-rotation.ts` and `auth-cleanup.ts`:**
   - `rotateAllEncryptedSecrets()` defers pending rows where `claim_id IS NOT NULL AND claim_expires_at > now` (and `verifyAllEncryptedSecrets(primaryOnlyEnv)` during `retireLegacyD1AutoKey()` catches any legacy `v1` tokens copied to `cloudflare_oauth_connections` / `cloudflare_accounts` if a `/confirm` raced just before rotation finished).
   - `auth-cleanup.ts` `DELETE` predicates MUST skip active leases: `WHERE expires_at <= ? OR (consumed_at IS NOT NULL AND quarantined_at IS NULL AND consumed_at <= ?) OR (quarantined_at IS NOT NULL AND quarantined_at <= ?)` (for `EXPIRED` rows, `expires_at <= nowIso` safely cleans expired orphan claims too, while live unexpired `CLAIMED` rows with `expires_at > nowIso` are never touched).
3. **Migration `0039` DDL Alignment (Steps 4, 6, 9, 11):**
   - Step 4 (`cloudflare_oauth_pending_new`) includes both Track C's `quarantined_at`, `quarantine_reason` AND Track A's `claim_id`, `claimed_at`, `claim_expires_at`, `claim_attempts`, plus `idx_cf_oauth_pending_claim`.
   - Step 6 (`broker_oauth_pending` `ALTER TABLE`) includes `quarantined_at`, `quarantine_reason`, `claim_id`, `claimed_at`, `claim_expires_at`, `claim_attempts`, plus `idx_broker_oauth_pending_claim` and sequential `CHECK` constraints (`scope_grant_status = 'unknown_omitted'` compatible).
   - Step 11 cutover assertions invoke `verifyAllEncryptedSecrets()` (asserting `verifiedTables.length === 17` and `0` unexpected failures/drifts) and assert `0` non-terminal claims with `consumed_at IS NOT NULL OR quarantined_at IS NOT NULL`.
4. **Pending-to-Connection 6-Step Lifecycle Atomicity (`cloudflare_oauth_connections` + `cloudflare_accounts`):**
   - Because direct `POST /api/accounts/oauth/confirm` now writes to `cloudflare_oauth_connections` (Table #13, 2 pairs) and `cloudflare_accounts` (Table #2, 3 pairs) inside the claim-fenced `DB.batch()`, newly created/updated connection & account ciphertexts inherit `pending.key_version` or fresh `encryptSecret(..., primaryKey, targetVersion)`. Re-encrypting under the current primary key during `/confirm` (or preserving valid `v2` + `verifyAllEncryptedSecrets()` gating `retireLegacyD1AutoKey()`) ensures zero orphaned legacy ciphertexts cross from `cloudflare_oauth_pending` into `cloudflare_oauth_connections`!
5. **`oauth_reconciliation_issues` Secret-Free Quarantine Logging:**
   - Runtime quarantine transitions (Step 2 Zod failure or Step 4 `PENDING_DECRYPT_FAILED`) use the identical allowlist (`B.0.4:755-765`) as Migration `0039` Step 4 — zero ciphertexts, zero IVs, zero hashes, zero tokens.

---

## 11. Track D — Consolidated Final Test Matrix

`[PROPOSED CORRECTION]` Authoritative pre-approval test specification covering Track A, Track B, Track C, and DDL/reconciler verification:

| Test ID | Suite Scope | Preconditions / Injection | Action | Required Pass Assertions |
| :--- | :--- | :--- | :--- | :--- |
| **`TC-PND-01`** | Claim-before-probe & zero intra-batch self-invalidation (`cloudflare_oauth_pending`) | Valid `PENDING` row + Spy on `decryptSecretWithEnv` & Cloudflare `fetchImpl` | Send valid `POST /api/accounts/oauth/confirm` across 2 accounts | `201 Created`; `1` connection created; `1` primary + `1` secondary junction link (or `2` primaries across the 2 accounts); Trigger `9.3` sets `oauth_connection_id`; `audit_logs` committed; pending row `consumed_at IS NOT NULL`, `claim_id IS NULL`, `[CONSUMED]`, `access_token_iv = ''`, `encrypted_refresh_token = NULL`, `refresh_token_iv = NULL`. |
| **`TC-PND-02`** | Concurrent `POST /confirm` contention (`cloudflare_oauth_pending` & `broker_oauth_pending`) | Valid `PENDING` row with delayed mock Cloudflare probe (`50ms`) | Fire 5 concurrent `POST /confirm` calls | Strictly **1** winner decrypts, probes, and returns `201`; **4** losers fail fast (`409 OAUTH_CONFIRM_IN_PROGRESS` / `409 PENDING_OAUTH_ALREADY_CONSUMED`), **0** duplicate CF HTTP calls, **0** duplicate accounts/connections. |
| **`TC-PND-03`** | Lease expiry & stale holder zero-mutation (`changes === 0` rollback proof) | Caller A holds `claim_id = A`; clock advances past `30s` `claim_expires_at`; Caller B steals lease and commits (`201`) | Caller A resumes and executes its final `DB.batch()` | Caller A's batch statements `0..k` match `0` rows (`<claimFence>` fails); `consumeChanges === 0`; Caller A returns `409 OAUTH_CONFIRM_LEASE_LOST`; Caller B's accounts/connections remain 100% intact. |
| **`TC-PND-04`** | Isolate crash recovery after `CLAIMED` | Simulate isolate abort after Step 3 sets `claim_id`, before `DB.batch()` | Advance clock past `claim_expires_at` (`31s`) and re-submit `POST /confirm` | Step 3 reclaims stale lease (`claim_attempts = 2`), preserves encrypted tokens cleanly, and succeeds (`201`). |
| **`TC-PND-05`** | Multi-account mid-batch SQL failure rollback (`direct` & `broker`) | `chosenAccounts = [acctA, acctB, acctC]`; inject SQL/trigger failure on `acctB` inside `DB.batch()` | Execute `POST /oauth/confirm` and `POST /broker/oauth/confirm` | HTTP `500`; `DB.batch()` rolls back `acctA` (`0` accounts/connections/junction links mutated); claim released (`claim_id = NULL`); retry succeeds (`201`) with all 3 accounts committed. |
| **`TC-PND-06`** | Broker quarantine `CHECK` compatibility, installation revocation race & direct conversion | (a) Malformed `broker_oauth_pending`; (b) Valid `CLAIMED` broker confirm vs concurrent `deactivateBrokerInstallation`; (c) Confirming existing `direct` OAuth account via broker | Run (a) `GET`/`POST`; (b) deactivate during probe; (c) broker `/confirm` | (a) `422` + `QUARANTINED` (`scope_grant_status = 'unknown_omitted'`, zero `CHECK` errors); (b) `<activeBrokerFence>` blocks commit (`0` rows mutated, `403`/`409`); (c) demotes direct primary link then sets `connection_origin = 'broker'` cleanly. |
| **`TC-PND-07`** | Expiry straddling probe & recoverable `409` preservation | (a) `expires_at` passes while CF HTTP probe runs; (b) `409 CLOUDFLARE_ACCOUNT_MISMATCH` & `409 OAUTH_DOWNGRADE_BLOCKED` | Execute `/confirm` under (a) and (b) | (a) Fresh `commitNowIso` fails `<claimFence>` (`0` rows committed); (b) claim released, tokens untouched, subsequent valid retry returns `201`. |
| **`TC-PND-08`** | Decrypt failure quarantine & secret-free evidence | Tamper `encrypted_access_token` on pending row | Run `POST /oauth/confirm` and `POST /broker/oauth/confirm` | Transitions `CLAIMED -> QUARANTINED`, scrubs tokens (`[QUARANTINED]`, `''`, `NULL`), records secret-free `oauth_reconciliation_issues`, returns `422`; replay returns `409 PENDING_OAUTH_QUARANTINED`. |
| **`TC-ENC-01`** | Machine-readable schema-drift parity check (`17` tables / `28` pairs) | Full schema `0001`–`0039` + `d1-bootstrap.ts` | Parse all `*_encrypted`/`encrypted_*`/`*_iv` columns and diff vs `ENCRYPTED_D1_INVENTORY` | Exact **17 tables / 28 pairs** match (`0` missing, `0` extra, `0` wrong PKs or `key_version` flags). |
| **`TC-ENC-02`** | Full 17-table / 28-pair verification, rotation & legacy key retirement | Seed legacy `v1` ciphertexts in **all 28 columns** across all **17 tables** (incl. `cloudflare_turnstile_configs` PK `organization_id`, `application_installation_secrets` with `0037` trigger, `project_git_triggers` both columns, `cloudflare_oauth_connections`, all 4 `broker_installations` cols) + `_wm_system_secrets` | Run `verifyAllEncryptedSecrets()`, `rotateAllEncryptedSecrets()`, and `retireLegacyD1AutoKey()` | `verifiedTables.length === 17`, `checkedCount === 28`, `rotated === 28`, `failed === 0`; `retireLegacyD1AutoKey()` refuses before rotation, succeeds after rotation; `application_installation_secrets` trigger passes; all 28 decrypt without `ENCRYPTION_KEY_PREVIOUS`. |
| **`TC-ENC-03`** | Fail-closed `listRowsStrict()` & retirement block on SQL error | Drop or corrupt 1 of the 17 encrypted tables / inject D1 query error | Run `verifyAllEncryptedSecrets()` and `retireLegacyD1AutoKey()` | `verifyAllEncryptedSecrets()` reports `ok: false` / table error; `retireLegacyD1AutoKey()` **throws and preserves `_wm_system_secrets`**. |
| **`TC-ENC-04`** | Complete sentinel & half-pair matrix across all 17 tables | Valid `[CONSUMED]`/`[QUARANTINED]`/`[REVOKED]` (incl. `broker_installations` `iv='[REVOKED]'` & legacy non-empty IVs on `broker_oauth_states`/`pending`) vs unpaired sentinels vs half-null `(ct && !iv)` | Run `verifyAllEncryptedSecrets()` & `rotateAllEncryptedSecrets()` | Valid sentinels skipped (stale IVs normalized -> `''`); unpaired sentinels, `[QUARANTINED]` without `quarantined_at`, and half-null pairs **all fail closed** in `failedRecords`. |
| **`TC-ENC-05`** | Active `CLAIMED` pending protection during rotation & KV overlap | `cloudflare_oauth_pending` in active `CLAIMED` (`claim_expires_at > now`) + live KV `mfa_pending` & `oauth_exchange` | Run `rotateAllEncryptedSecrets()` while claim active + test KV redeem with `ENCRYPTION_KEY_PREVIOUS` | Rotation skips active `CLAIMED` row (`deferredActiveClaims >= 1`) without corrupting in-flight claim; KV tickets decrypt cleanly within `15m` overlap window. |
| **`TC-CLN-01`** | Auth cleanup across pending, broker, expired & active claims | Expired, aged consumed (`> 24h`), live `PENDING`, active `CLAIMED`, and quarantined (`< 7d` vs `> 7d`) rows | Run `cleanupExpiredAuthRecords()` | Deletes expired, aged consumed, and `> 7d` quarantined rows in `500`-row batches; preserves live `PENDING`, active `CLAIMED`, `< 7d` quarantined rows, and `oauth_reconciliation_issues`. |
| **`TC-MIG-03A`** | One-time Migration `0039` DDL (`Steps 1–9`), `_wm_migrations` & rollback | Dirty `0001`–`0038` DB (`B.0.4` §6.1 fixtures + Track A claim cols/indexes) | Apply `0039` once; re-invoke runner; test checksum drift; inject mid-Step 3 error | All rebuilds, `ALTER` cols, indexes (`idx_*_pending_claim`), triggers, composite FKs pass; re-run skips via `_wm_migrations`; checksum drift fails closed; mid-step failure rolls back cleanly; `inspectMigrationSqlSafety()` returns `[]`. |
| **`TC-MIG-03B`** | Resumable Step 10 reconciler & Step 11 `17/28` cutover gate | Migrated dirty DB (`TC-MIG-03A` output) | Run Step 10 with injected crash after Batch 1 -> resume -> re-run Step 10 + Step 11 twice consecutively | Exact idempotency across `Run 2` & `Run 3`; `0` duplicate links/issues; `0` provenance upgrades; Step 11 passes `100%` of SQL + `17/28` encryption assertions. |

---

## 12. Track E — Verdict and Next-Step Decision

### Authoritative Verdict

**`PASS — READY TO REQUEST PHASE 1F-B IMPLEMENTATION APPROVAL`**

*(Conditioned explicitly on binding this `B.0.5` document as the authoritative specification superseding the two defects in `B.0.4`: `§5.3–5.4` intra-batch `consumed_at` / `pendingGuard` ordering [`:815-823, 883-885`] and the `"24 pairs"` inventory count label [`:35, 64, 944`].)*

### Explicit Verification Against All 10 `PASS` Criteria

1. **Atomic pending protocol without intra-batch self-invalidation (`PASS`):** Track A §4 replaces `B.0.4:883` with inline `PENDING -> CLAIMED -> CONSUMED` leasing plus `<claimFence>` on every side-effect statement `0..k-1` and terminal `UPDATE ... [CONSUMED]` at statement `k` (last in `DB.batch()`).
2. **Concurrency, lease expiry, crash recovery, disconnect/revoke races & partial failures (`PASS`):** Covered completely in §4 and §5 across both `cloudflare_oauth_pending` and `broker_oauth_pending` (fixes `broker.ts:1775-1860`).
3. **Inventory count reconciled (`17` vs `24` vs `28` actual) (`PASS`):** Programmatically proven across all 102 D1 tables in `migrations/0001`–`0038`: **17 D1 tables / 28 ciphertext-IV pairs** (`8 tables / 11 pairs` currently covered; `9 full tables + 1 column = 17 pairs` missing; `"24"` was a `B.0.3`/`B.0.4` arithmetic typo).
4. **All D1 fields, IVs, `key_version`, sentinels & exclusions accounted for (`PASS`):** §7.1 lists all 28 pairs; §7.2 accounts for both KV prefixes; §8.1 accounts for `_wm_system_secrets`, hashes, SPKI keys, `plain_value`, and `_wm_source_blobs`.
5. **Single shared inventory for `encryption-rotation.ts` (`PASS`):** `ENCRYPTED_D1_INVENTORY` (§9.1) unifies verification, rotation, reporting, fail-closed `listRowsStrict()`, sentinel normalization, and `retireLegacyD1AutoKey()`.
6. **Step 11 cutover assertions, tests & `retireLegacyD1AutoKey()` aligned on `17/28` (`PASS`):** §9.2 and §11 (`TC-ENC-01`..`05`, `TC-MIG-03B`) enforce identical `17/28` pass gates.
7. **All special cases explicitly handled (`PASS`):** §8.2 covers `cloudflare_turnstile_configs` PK `organization_id`, `application_installation_secrets` trigger `0037:219-232`, `project_git_triggers` dual columns sharing `key_version`, `broker_installations` 4 pairs + `iv='[REVOKED]'`, `broker_oauth_states`/`broker_oauth_pending` un-cleared IVs & `0014:77` `scope_grant_status` `CHECK`, `user_oauth_states`, `cloudflare_oauth_connections`, and active `CLAIMED` rows.
8. **Zero remaining contradictions between Track A, Track B, `B.0.4`, and `B.0.5` (`PASS`):** Track C (§10) reconciles `[CLAIMED]`/`[CONSUMED]`/`[QUARANTINED]`/`[REVOKED]`, rotation deferral, cleanup filters, Step 4/Step 6 DDL additions, and supersession of `B.0.4`'s two defective clauses.
9. **Migration DDL & runtime constraints respected (`PASS`):** All Step 4/Step 6 additions satisfy `scripts/migrate-d1.ts:12-87` (`inspectMigrationSqlSafety()`) and SQLite `ALTER TABLE ADD COLUMN` multi-column `CHECK` constraints (verified in-memory on Node 22 SQLite).
10. **Full consolidated test expectations defined (`PASS`):** Track D (§11) specifies deterministic assertions across all concurrency, crash, failure-injection, sentinel, retention, DDL, and reconciler cases.

---

## 13. Exact Next-Step Recommendation

1. **Request Phase 1F-B Implementation Approval** anchored to `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md` **as amended by this `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md`** (no code, migration, or database changes should occur until explicit Phase 1F-B authorization is granted).
2. **Upon Phase 1F-B Authorization, Execute in Strict Order:**
   1. Author `migrations/0039_*.sql` incorporating `B.0.4` §8 plus Track A's `claim_id` / `claimed_at` / `claim_expires_at` / `claim_attempts` columns & indexes on `cloudflare_oauth_pending_new` (Step 4) and `broker_oauth_pending` (Step 6, `scope_grant_status = 'unknown_omitted'` on quarantine `CHECK`), register entry `39` in `src/worker/d1-bootstrap.ts`, and mirror in `performBootstrap()`.
   2. Implement `ENCRYPTED_D1_INVENTORY` (17 tables / 28 pairs), fail-closed `listRowsStrict()`, sentinel validation/normalization, active-claim rotation deferral, and `retireLegacyD1AutoKey()` gating in `src/worker/services/encryption-rotation.ts`, plus the schema-drift test (`TC-ENC-01`) and `17/28` test suite (`TC-ENC-02`..`05`).
   3. Refactor `accounts.ts`, `broker.ts`, `cloudflare-integrations.ts`, `credentials.ts`, `scope-response.ts`, `auth-cleanup.ts`, and the Step 10 reconciler + Step 11 gate onto Track A (`§4` claim-and-commit pending confirm + `B.0.4` 3-branch refresh lease + 6-step junction lifecycle) and Track B/C fail-closed provenance/quarantine.
   4. Execute the complete Track D test matrix (`TC-PND-*`, `TC-ENC-*`, `TC-CLN-01`, `TC-MIG-03A`, `TC-MIG-03B`, plus `B.0.4` `TC-LCK-*`, `TC-PRV-*`, `TC-ISO-01`, `TC-PRI-01`) and `inspectMigrationSqlSafety()` before any staging cutover.
