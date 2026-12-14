# Phase 1F-B.0.6 — Final Transaction Integrity and Encryption Gate Audit

**Document Status:** Read-Only Final Verification Audit (`B.0.6`) — **Design & Audit Artifact Only**
**Reference Baseline:** `PHASE_1F_B0_3_MIGRATION_0039_FINAL_BLOCKER_AUDIT.md` (`B.0.3`), `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md` (`B.0.4`), `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md` (`B.0.5`), `PHASE_1F_B0_2_MIGRATION_0039_FINAL_DESIGN_AUDIT.md` (`B.0.2`), `migrations/0001_initial.sql`–`0038_cloudflare_oauth_permissions.sql`, `src/`, `tests/`, and `scripts/migrate-d1.ts`.
**Historical Preservation Rule:** `B.0.5` remains untouched historical evidence. This `B.0.6` report explicitly supersedes only the affected `B.0.5` clauses listed in Section 12.
**Execution & Mutation Boundary:** Strictly read-only. Zero application source code, tests, existing migrations (`0001`–`0038`), `d1-bootstrap.ts`, configs, workflows, or prior reports modified. Migration `0039` was neither created nor executed. All SQL proof checks were executed solely in isolated ephemeral `:memory:` SQLite (`node:sqlite`) and static `inspectMigrationSqlSafety()`. No Git repository exists in `/app/applet`.

---

## Legend of Epistemic Tags

- `[VERIFIED FACT]` — Directly observed in existing repository source files, migrations `0001`–`0038`, `B.0.2`–`B.0.5`, or isolated `:memory:` `node:sqlite` (`DatabaseSync`) / `inspectMigrationSqlSafety()` checks during this audit.
- `[PROPOSED CORRECTION]` — Unimplemented architectural, SQL, trigger, TypeScript, or test specification defined in this audit to resolve verified defects before requesting Phase 1F-B implementation approval.
- `[UNVERIFIED ASSUMPTION]` — Live Cloudflare D1 production/staging execution characteristics (latency under multi-row subqueries, Worker wall-clock jitter) that cannot be measured locally without Phase 1F-B execution.

---

## 1. Executive Summary

`[VERIFIED FACT]` Reinspecting `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md` (`B.0.5`) against `src/runtime/d1-sqlite.ts`, `src/worker/routes/accounts.ts`, `src/worker/routes/broker.ts`, `src/worker/services/encryption-rotation.ts`, `src/worker/services/auth-cleanup.ts`, `migrations/0001`–`0038`, and `B.0.2`/`B.0.4` uncovered **four remaining transaction-integrity, concurrency, and encryption-gate gaps** that prevent `B.0.5` from being unconditional without this `B.0.6` remediation:

1. **Track A — Silent `0`-Row Batch Commit Vulnerability (`CRIT-A1-06`) & Incomplete-Batch Risk (`HIGH-A2-06`):**
   - `B.0.5` §4.4 (`:216-274`) relies on `<claimFence>` (`WHERE EXISTS (... claim_id = :claimId ...)`) across statements `0..k-1`, followed by terminal `UPDATE ... SET consumed_at = :commitNowIso ...` at statement `k`, and checks `batchResults[k].meta.changes === 1` *after* `DB.batch()` returns.
   - `[VERIFIED FACT]` `LocalD1Database.batch()` (`src/runtime/d1-sqlite.ts:192-215`) and Cloudflare D1 execute `ROLLBACK` **only on thrown SQLite errors**—not when any statement affects `0` rows (`meta.changes === 0`). Consequently, if statement `k` still matches (`consumeChanges === 1`) while any required upstream mutation (`0..k-1`) silently affected `0` rows (e.g., `cloudflare_accounts` `WHERE` miss, Step 5 primary link promotion missing after Step 3 already demoted the prior primary link, or omitted `audit_logs` / `cloudflare_oauth_connections`), `DB.batch()` **COMMITS** the terminal `[CONSUMED]` wipe and permanently destroys the user's OAuth grant with partial/empty infrastructure state. Conversely, if `0..k-1` mutate rows while `stmt_k` fails to match (or is omitted by a code bug), `DB.batch()` also commits orphaned writes without terminal consumption.
   - `[PROPOSED CORRECTION]` Introduces **database-enforced transaction-level success invariants**: additive correlation column `last_oauth_claim_id` on `cloudflare_accounts`, `cloudflare_oauth_connections`, and `cloudflare_oauth_connection_accounts`; non-secret `commit_manifest_json` on both pending tables; a zero-row sentinel table `oauth_confirm_commit_verifier` (`BEFORE INSERT` always ending in `RAISE(IGNORE)` on clean/stale-claim batches); and strict `BEFORE UPDATE` triggers (`trg_cf_oauth_pending_atomic_consume`, `trg_broker_oauth_pending_atomic_consume`) plus `trg_oauth_confirm_commit_verifier_insert`. Verified in `:memory:` `node:sqlite`: **any** missing or `0`-row required mutation, partial state, or mismatch triggers `RAISE(ABORT)` and rolls back **100% of `DB.batch()`**, whereas genuine lease loss (`0` mutations + `claim_id != :claimId`) cleanly exits via `RAISE(IGNORE)` so the route returns `409 OAUTH_CONFIRM_LEASE_LOST`.

2. **Track B — Pre-Claim Quarantine vs. Active-Claim Race (`HIGH-B1-06`):**
   - `B.0.5:168-171` validates payloads *before* claiming and issues `UPDATE ... WHERE id = ? AND organization_id = ? AND quarantined_at IS NULL AND consumed_at IS NULL` without excluding active leases (`(claim_id IS NULL OR claim_expires_at <= :nowIso)`). A concurrent `GET /pending/:token` or racing `POST /confirm` could clobber a live `CLAIMED` row, violate `CHECK (quarantined_at IS NULL OR claim_id IS NULL)` (`B.0.5:142-144`), or record inconsistent `oauth_reconciliation_issues`.
   - `[PROPOSED CORRECTION]` Adopts **Option 2 (Conditional Claim-Exclusive Pre-Claim Quarantine + Claim-Fenced Re-Validation & Decryption Quarantine on `/confirm`)** across all **7 state transitions**, preserving read-only `GET /pending` semantics for valid requests while making every pre-claim quarantine strictly atomic and claim-safe.

3. **Track C — Missing `verifiedPairs === 28` & `deferredActiveClaims === 0` Retirement Gates (`HIGH-C1-06`):**
   - `B.0.5:468, 473` gates `verifyAllEncryptedSecrets()` and `retireLegacyD1AutoKey()` on `verifiedTables.length === 17 && tableErrors.length === 0 && failedRecords.length === 0`, defining `expectedPairCount: 28` without tracking or asserting **`verifiedPairs === 28`** across an explicit pair-level completeness equation, and without blocking `retireLegacyD1AutoKey()` when `deferredActiveClaims > 0`.
   - `[PROPOSED CORRECTION]` Defines `PairVerificationSummary` across all **6 pair states** (`verified_decrypted`, `verified_absent_nullable`, `verified_empty_table`, `verified_terminal_sentinel`, `deferred_active_claim`, `failed`/`not_inspected`), enforces `decryptedRows + absentNullableRows + validSentinelRows + deferredActiveClaimRows + failedRows === tableRowCount` per pair, and requires `verifiedTables.length === 17 && verifiedPairs === 28 && deferredActiveClaims === 0 && failedRecords.length === 0 && tableErrors.length === 0 && ok === true` before `retireLegacyD1AutoKey()` may delete `_wm_system_secrets` or KV `system:auto_encryption_key`.

- **Final Verdict:** **`PASS — READY TO REQUEST PHASE 1F-B IMPLEMENTATION APPROVAL`** *(subject strictly to binding this `B.0.6` specification over the four superseded `B.0.5` clauses itemized in Section 12).*

---

## 2. Scope and Read-Only Verification

### 2.1 Git & Workspace Baseline (`[VERIFIED FACT]`)
- **Git Metadata Limitation:** `/app/applet` contains no `.git` directory (`ls: cannot access '.git': No such file or directory`). Commit history, branch pointers, and `git diff` cannot be audited; verification rests entirely on direct inspection of repository files on disk.
- **Unmodified Baseline:**
  - `migrations/` contains **38** SQL files (`0001_initial.sql` through `0038_cloudflare_oauth_permissions.sql`), matching `REQUIRED_MIGRATIONS` (`src/worker/d1-bootstrap.ts:4-43`). No `0039_*.sql` file exists.
  - Prior audit reports `PHASE_1F_B0_MIGRATION_0039_ARCHITECTURE_DESIGN.md` through `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md` remain untouched.
  - Zero edits were made to `src/`, `tests/`, `scripts/`, `migrations/0001`–`0038`, or local/remote databases.

### 2.2 Verification Methods Executed (`[VERIFIED FACT]`)
1. **Direct Source & Schema Audit:** Re-verified `src/runtime/d1-sqlite.ts:160-240`, `src/worker/routes/accounts.ts:2080-2375`, `src/worker/routes/broker.ts:250-425, 1620-1877`, `src/worker/services/encryption-rotation.ts:1-180, 450-599`, `src/worker/services/auth-cleanup.ts:140-280`, `scripts/migrate-d1.ts:1-90`, `migrations/0001_initial.sql`, `0013_platform_integrations.sql`, `0014_central_broker_integration.sql`, `0015_broker_hardening.sql`, and `0017_cloudflare_oauth_integrations.sql`, plus cross-checking `B.0.2:140-230, 300-620, 890-1060` and `B.0.4:730-900`.
2. **Isolated `:memory:` SQLite Verification (`node:sqlite` `DatabaseSync`):** Executed both multi-account `direct` (`cloudflare_oauth_pending`) and `broker` (`broker_oauth_pending`) confirmation batches, `0`-row partial mutation injections (including Step 3 demote + Step 5 missing link promotion), incomplete batch detection (omitted terminal consume / omitted `audit_logs`), direct-to-broker conversion alongside Step 9.3/9.4 triggers, stale-claim `409` non-throw verification, and Track B conditional quarantine vs. live `CLAIMED` rows—all exiting cleanly with code `0`.
3. **Migration Safety Validator Check:** Executed `inspectMigrationSqlSafety('0039_test.sql', proposedSql)` via `npx tsx` on the new Track A DDL (`last_oauth_claim_id`, `commit_manifest_json`, `oauth_confirm_commit_verifier`, and triggers) — returned `[]` (zero safety violations).

---

## 3. Track A — Final Commit Statement Analysis

### 3.1 Reinspecting `B.0.5` §4.4 Against Actual D1 Batch Semantics (`[VERIFIED FACT]`)

| Attribute | `B.0.5` §4.4 Specification (`B.0.5:216-274`) | Actual D1 / `LocalD1Database.batch()` Reality (`src/runtime/d1-sqlite.ts:192-215`) |
| :--- | :--- | :--- |
| **Rollback trigger** | `catch` handles thrown SQL errors (`:273`); non-thrown partial writes rely on checking `batchResults[last].meta.changes === 1` *after* `DB.batch()` returns (`:271-272`). | `BEGIN IMMEDIATE` -> sequential `stmt.execDirectAll()` -> `COMMIT`. `ROLLBACK` runs **only inside `catch (err)`**. When `COMMIT` runs, any earlier statement with `changes > 0` or `0` is **permanently persisted**. |
| **Direct OAuth write set (`accounts.ts` + `0039`)** | (1) `cloudflare_accounts` `INSERT`/`UPDATE` (without `oauth_connection_id`), (2) `cloudflare_oauth_connections` `INSERT`/`UPDATE`, (3) demote prior primary link(s), (4) upsert new non-primary link, (5) promote new primary link (`Trigger 9.3` syncs `oauth_connection_id`), (6) `audit_logs` `INSERT`, (7) `cloudflare_oauth_pending` terminal `[CONSUMED]` `UPDATE`. | If statements `(1)`–`(6)` are fenced by `<claimFence>` AND statement `(7)` also checks `<claimFence>`, `consumeChanges === 1` only proves **statement `(7)`** matched `pending` — it proves **nothing** about whether `(1)`, `(2)`, `(3)`, `(4)`, `(5)`, or `(6)` actually matched/updated all required target rows! |
| **Broker OAuth write set (`broker.ts` + `0039`)** | (1) Optional direct->broker primary link demotion + `cloudflare_accounts` `INSERT`/`UPDATE` per `chosenAccounts`, (2) `audit_logs` `INSERT`, (3) `broker_oauth_pending` terminal `[CONSUMED]` `UPDATE`. | If any `cloudflare_accounts` `UPDATE` (e.g., race on `cf_account_id` or missing target row) or `audit_logs` `INSERT` yields `0` rows while `broker_oauth_pending` is still `CLAIMED`, statement `(3)` STILL succeeds (`consumeChanges === 1`) and `COMMIT`s `[CONSUMED]` with zero/partial account writes! |

#### Finding `CRIT-A1-06`: Post-Batch `consumeChanges === 1` Cannot Prevent `0`-Row Partial Commits
- **Severity:** **Critical**
- **Evidence:** `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md:235-274`; `src/runtime/d1-sqlite.ts:192-215`; `src/worker/routes/accounts.ts:2328-2373`; `src/worker/routes/broker.ts:1775-1860`.
- **Technical Impact:** `[VERIFIED FACT]` Inside a single SQLite `BEGIN IMMEDIATE ... COMMIT` transaction, `UPDATE ... WHERE ... AND <claimFence>` returning `meta.changes === 0` is **not an error** in SQLite/D1. Once `await env.DB.batch(statements)` resolves, `COMMIT` has **already completed** (`d1-sqlite.ts:204`). Therefore:
  1. **Silent `0`-Row Side Effect + Committed `[CONSUMED]`:** If `cloudflare_accounts` `UPDATE` matches `0` rows (e.g., concurrent account deletion/reassignment of `cf_account_id` or missing account `id`), OR Step 3 demotes an existing primary link in `cloudflare_oauth_connection_accounts` (`changes = 1`) and Step 5 fails to promote the replacement link (`changes = 0`), OR `cloudflare_oauth_connections` `UPDATE` matches `0` rows, statement `k` (`UPDATE ..._oauth_pending SET consumed_at = ...`) STILL sees `claim_id = :claimId` and matches `1` row! Result: `COMMIT` persists `[CONSUMED]`, permanently destroying the user's OAuth tokens while leaving missing/demoted/orphaned account state.
  2. **Silent `0`-Row Terminal Pending `UPDATE` After Side Effects Already Mutated:** If side-effect statements `0..k-1` mutated rows (or an engineer changed statement order/omitted `<claimFence>`), and statement `k` returned `0` rows (e.g., subtle parameter mismatch on `commitNowIso` or omitted `WHERE` clause), inspecting `consumeChanges === 1` after `DB.batch()` returns an error while statements `0..k-1` are already **committed** to D1!
  3. **Broker Direct-to-Broker Demotion Column Naming Trap:** Verified against `B.0.2:575, 908, 995-1025`: `cloudflare_oauth_connection_accounts` uses column **`connection_id`** (not `oauth_connection_id`), and `trg_cf_accounts_oauth_ptr_update` (`B.0.2:995-1025`) aborts clearing `oauth_connection_id` while `is_primary_for_account = 1` exists. If a broker `UPDATE` attempts direct-to-broker conversion without first demoting `is_primary_for_account = 0`, it aborts; if it demotes `is_primary_for_account = 0` (`changes = 1`) and then the `cloudflare_accounts` `UPDATE` affects `0` rows, the account loses its primary link while `broker_oauth_pending` becomes `[CONSUMED]`.
- **Required Correction:** `[PROPOSED CORRECTION]` Move success verification **inside the D1 transaction prior to `COMMIT`** via database-enforced `BEFORE UPDATE` triggers on `cloudflare_oauth_pending` / `broker_oauth_pending` plus a zero-row trailing `INSERT INTO oauth_confirm_commit_verifier` trigger (`trg_oauth_confirm_commit_verifier_insert`) defined in Section 4. Any missing, incomplete, or `0`-row mutation calls `RAISE(ABORT, ...)` inside the SQLite transaction, forcing automatic `ROLLBACK`.
- **Verification Method:** `:memory:` `node:sqlite` failure-injection suite (`TC-A-01`..`TC-A-10`, Section 5), already proven for Cases A, B1, B2, and D on Node `v22` `node:sqlite`.

#### Finding `HIGH-A2-06`: Missing Enforcement Against Incomplete `DB.batch()` Statement Construction
- **Severity:** **High**
- **Evidence:** `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md:235-270`; `src/worker/routes/accounts.ts:2328-2335, 2423`; `src/worker/routes/broker.ts:1831-1870`.
- **Technical Impact:** `[VERIFIED FACT]` Checking only `batchResults[k].meta.changes === 1` cannot detect if a route handler omits `audit_logs`, omits one account out of `N` selected accounts, skips creating/updating `cloudflare_oauth_connections`, or forgets to execute the terminal pending `UPDATE` after mutating `cloudflare_oauth_connections` / `cloudflare_accounts`.
- **Required Correction:** `[PROPOSED CORRECTION]` Store a secret-free expected `commit_manifest_json` in the terminal pending `UPDATE` (declaring exact `mode`, `connectionId` or `installationId`, `auditLogId`, and every `{ accountId, cfAccountId, expectedStatus, expectedLinkStatus }`), stamp `last_oauth_claim_id = :claimId` and `updated_at = :commitNowIso` on every mutated connection, account, and junction row, and terminate every confirm `DB.batch()` with `INSERT INTO oauth_confirm_commit_verifier (...)`. The triggers verify exact `COUNT(*)` and per-manifest-element existence inside SQLite before `COMMIT`.
- **Verification Method:** Failure-injection cases `TC-A-06` and `TC-A-07` (Section 5).

---

## 4. Track A — Transaction-Level Success Invariants

### 4.1 Additive Schema Extensions Required for DB-Enforced Commit Integrity (`[PROPOSED CORRECTION]`)

All additions below pass `scripts/migrate-d1.ts:12-87` (`inspectMigrationSqlSafety()` verified `[]`) and are strictly additive/idempotent alongside `B.0.4` / `B.0.5`:

1. **Migration Step 4 (`cloudflare_oauth_pending_new`) & Step 6 (`broker_oauth_pending` `ALTER TABLE`):**
   - Add **`commit_manifest_json TEXT`** (nullable; populated only at terminal `CLAIMED -> CONSUMED` commit with non-secret structural manifest, never access/refresh tokens or secrets; cleared or retained safely until `PURGED`).
   - Update terminal `CONSUMED` `CHECK` rule on both tables: when `consumed_at IS NOT NULL AND quarantined_at IS NULL`, `claim_id IS NULL AND claimed_at IS NULL AND claim_expires_at IS NULL AND encrypted_access_token IN ('[CONSUMED]', '[REVOKED]') AND access_token_iv = '' AND encrypted_refresh_token IS NULL AND refresh_token_iv IS NULL`. *(Note: legacy pre-0039 consumed rows can have `commit_manifest_json IS NULL`; the `BEFORE UPDATE` trigger enforces non-null valid `commit_manifest_json` for all post-0039 `CLAIMED -> CONSUMED` transitions!)*
2. **Migration Step 6 Additive Correlation Columns & Indexes:**
   - `ALTER TABLE cloudflare_oauth_connections ADD COLUMN last_oauth_claim_id TEXT;`
   - `ALTER TABLE cloudflare_accounts ADD COLUMN last_oauth_claim_id TEXT;`
   - `ALTER TABLE cloudflare_oauth_connection_accounts ADD COLUMN last_oauth_claim_id TEXT;`
   - Supporting indexes for fast `O(1)` trigger verification:
     - `CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_claim ON cloudflare_oauth_connections(organization_id, last_oauth_claim_id) WHERE last_oauth_claim_id IS NOT NULL;`
     - `CREATE INDEX IF NOT EXISTS idx_cf_accounts_claim ON cloudflare_accounts(organization_id, last_oauth_claim_id) WHERE last_oauth_claim_id IS NOT NULL;`
     - `CREATE INDEX IF NOT EXISTS idx_cf_oauth_conn_accts_claim ON cloudflare_oauth_connection_accounts(organization_id, last_oauth_claim_id) WHERE last_oauth_claim_id IS NOT NULL;`
3. **Zero-Row Transaction Verifier Sentinel Table (`oauth_confirm_commit_verifier`):**
   ```sql
   -- [DESIGN ONLY - NOT EXECUTED] Permanently empty verifier table (BEFORE INSERT ends in RAISE(IGNORE))
   CREATE TABLE IF NOT EXISTS oauth_confirm_commit_verifier (
     pending_table TEXT NOT NULL CHECK (pending_table IN ('cloudflare_oauth_pending', 'broker_oauth_pending')),
     pending_id TEXT NOT NULL,
     organization_id TEXT NOT NULL,
     claim_id TEXT NOT NULL,
     commit_now_iso TEXT NOT NULL
   );
   ```

### 4.2 Authoritative Commit-Invariant Triggers (`[PROPOSED CORRECTION]`)

```sql
-- ============================================================================
-- [DESIGN ONLY - NOT EXECUTED]
-- Track A: Database-Enforced Transaction-Level Commit Invariants (Direct + Broker + Verifier)
-- Verified in isolated :memory: node:sqlite (DatabaseSync) + inspectMigrationSqlSafety()
-- ============================================================================

-- 1) Direct OAuth Pending Terminal Consume Trigger
CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_pending_atomic_consume
BEFORE UPDATE ON cloudflare_oauth_pending
WHEN OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL AND NEW.quarantined_at IS NULL
BEGIN
  -- Bypass strict commit manifest check ONLY for explicit legacy/admin revocation scrub
  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_NO_ACTIVE_CLAIM')
  WHERE NEW.encrypted_access_token != '[REVOKED]'
    AND (OLD.claim_id IS NULL OR NEW.claim_id IS NOT NULL);

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_SCRUB_INCOMPLETE')
  WHERE NEW.encrypted_access_token NOT IN ('[CONSUMED]', '[REVOKED]')
     OR NEW.access_token_iv != ''
     OR NEW.encrypted_refresh_token IS NOT NULL
     OR NEW.refresh_token_iv IS NOT NULL
     OR (NEW.encrypted_access_token = '[CONSUMED]' AND NEW.accounts_json != '[]');

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_LEASE_OR_PENDING_EXPIRED')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND (
      OLD.claim_expires_at IS NULL
      OR OLD.claim_expires_at <= NEW.consumed_at
      OR OLD.expires_at <= NEW.consumed_at
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_INVALID_MANIFEST')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND (
      NEW.commit_manifest_json IS NULL
      OR json_valid(NEW.commit_manifest_json) != 1
      OR json_extract(NEW.commit_manifest_json, '$.mode') != 'direct'
      OR json_type(NEW.commit_manifest_json, '$.connectionId') != 'text'
      OR json_type(NEW.commit_manifest_json, '$.auditLogId') != 'text'
      OR json_type(NEW.commit_manifest_json, '$.accounts') != 'array'
      OR json_array_length(NEW.commit_manifest_json, '$.accounts') < 1
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_AUDIT_MISSING')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND NOT EXISTS (
      SELECT 1 FROM audit_logs a
      WHERE a.id = json_extract(NEW.commit_manifest_json, '$.auditLogId')
        AND a.organization_id = OLD.organization_id
        AND a.created_at = NEW.consumed_at
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_CONNECTION_MISSING')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND NOT EXISTS (
      SELECT 1 FROM cloudflare_oauth_connections c
      WHERE c.id = json_extract(NEW.commit_manifest_json, '$.connectionId')
        AND c.organization_id = OLD.organization_id
        AND c.user_id = OLD.user_id
        AND c.status = 'connected'
        AND c.encrypted_access_token IS NOT NULL
        AND LENGTH(c.encrypted_access_token) > 0
        AND c.encrypted_access_token NOT IN ('[CONSUMED]', '[QUARANTINED]', '[REVOKED]')
        AND c.access_token_iv IS NOT NULL
        AND LENGTH(c.access_token_iv) > 0
        AND c.last_oauth_claim_id = OLD.claim_id
        AND c.updated_at = NEW.consumed_at
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_ACCOUNT_COUNT_MISMATCH')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND (
      SELECT COUNT(*) FROM cloudflare_accounts ca
      WHERE ca.organization_id = OLD.organization_id
        AND ca.last_oauth_claim_id = OLD.claim_id
        AND ca.updated_at = NEW.consumed_at
    ) != json_array_length(NEW.commit_manifest_json, '$.accounts');

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_ACCOUNT_INVARIANT_FAILED')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND EXISTS (
      SELECT 1
      FROM json_each(NEW.commit_manifest_json, '$.accounts') je
      WHERE NOT EXISTS (
        SELECT 1 FROM cloudflare_accounts ca
        WHERE ca.id = json_extract(je.value, '$.accountId')
          AND ca.organization_id = OLD.organization_id
          AND LOWER(ca.cf_account_id) = LOWER(json_extract(je.value, '$.cfAccountId'))
          AND ca.auth_type = 'oauth'
          AND ca.connection_origin = 'direct'
          AND ca.oauth_connection_id = json_extract(NEW.commit_manifest_json, '$.connectionId')
          AND ca.status = json_extract(je.value, '$.expectedStatus')
          AND ca.last_oauth_claim_id = OLD.claim_id
          AND ca.updated_at = NEW.consumed_at
      )
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_LINK_COUNT_MISMATCH')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND (
      SELECT COUNT(*) FROM cloudflare_oauth_connection_accounts j
      WHERE j.organization_id = OLD.organization_id
        AND j.connection_id = json_extract(NEW.commit_manifest_json, '$.connectionId')
        AND j.is_primary_for_account = 1
        AND j.last_oauth_claim_id = OLD.claim_id
        AND j.updated_at = NEW.consumed_at
    ) != json_array_length(NEW.commit_manifest_json, '$.accounts');

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_LINK_INVARIANT_FAILED')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND EXISTS (
      SELECT 1
      FROM json_each(NEW.commit_manifest_json, '$.accounts') je
      WHERE NOT EXISTS (
        SELECT 1 FROM cloudflare_oauth_connection_accounts j
        WHERE j.organization_id = OLD.organization_id
          AND j.connection_id = json_extract(NEW.commit_manifest_json, '$.connectionId')
          AND j.cloudflare_account_id = json_extract(je.value, '$.accountId')
          AND LOWER(j.cf_account_id) = LOWER(json_extract(je.value, '$.cfAccountId'))
          AND j.link_status = json_extract(je.value, '$.expectedLinkStatus')
          AND j.is_primary_for_account = 1
          AND j.last_oauth_claim_id = OLD.claim_id
          AND j.updated_at = NEW.consumed_at
      )
    );
END;

-- 2) Broker OAuth Pending Terminal Consume Trigger
CREATE TRIGGER IF NOT EXISTS trg_broker_oauth_pending_atomic_consume
BEFORE UPDATE ON broker_oauth_pending
WHEN OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL AND NEW.quarantined_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_NO_ACTIVE_CLAIM')
  WHERE NEW.encrypted_access_token != '[REVOKED]'
    AND (OLD.claim_id IS NULL OR NEW.claim_id IS NOT NULL);

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_SCRUB_INCOMPLETE')
  WHERE NEW.encrypted_access_token NOT IN ('[CONSUMED]', '[REVOKED]')
     OR NEW.access_token_iv != ''
     OR NEW.encrypted_refresh_token IS NOT NULL
     OR NEW.refresh_token_iv IS NOT NULL
     OR (NEW.encrypted_access_token = '[CONSUMED]' AND NEW.accounts_json != '[]');

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_LEASE_OR_PENDING_EXPIRED')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND (
      OLD.claim_expires_at IS NULL
      OR OLD.claim_expires_at <= NEW.consumed_at
      OR OLD.expires_at <= NEW.consumed_at
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_INVALID_MANIFEST')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND (
      NEW.commit_manifest_json IS NULL
      OR json_valid(NEW.commit_manifest_json) != 1
      OR json_extract(NEW.commit_manifest_json, '$.mode') != 'broker'
      OR json_extract(NEW.commit_manifest_json, '$.installationId') != OLD.installation_id
      OR json_type(NEW.commit_manifest_json, '$.auditLogId') != 'text'
      OR json_type(NEW.commit_manifest_json, '$.accounts') != 'array'
      OR json_array_length(NEW.commit_manifest_json, '$.accounts') < 1
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_AUDIT_MISSING')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND NOT EXISTS (
      SELECT 1 FROM audit_logs a
      WHERE a.id = json_extract(NEW.commit_manifest_json, '$.auditLogId')
        AND a.organization_id = OLD.organization_id
        AND a.created_at = NEW.consumed_at
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_INSTALLATION_INVALID')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND json_extract(NEW.commit_manifest_json, '$.instSource') = 'database'
    AND NOT EXISTS (
      SELECT 1 FROM broker_installations bi
      WHERE bi.installation_id = OLD.installation_id
        AND (bi.organization_id IS NULL OR bi.organization_id = OLD.organization_id)
        AND bi.status = 'verified'
        AND bi.revoked_at IS NULL
        AND bi.deactivated_by IS NULL
        AND bi.rotation_state != 'recovery_required'
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_ACCOUNT_COUNT_MISMATCH')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND (
      SELECT COUNT(*) FROM cloudflare_accounts ca
      WHERE ca.organization_id = OLD.organization_id
        AND ca.last_oauth_claim_id = OLD.claim_id
        AND ca.updated_at = NEW.consumed_at
    ) != json_array_length(NEW.commit_manifest_json, '$.accounts');

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_ACCOUNT_INVARIANT_FAILED')
  WHERE NEW.encrypted_access_token = '[CONSUMED]'
    AND EXISTS (
      SELECT 1
      FROM json_each(NEW.commit_manifest_json, '$.accounts') je
      WHERE NOT EXISTS (
        SELECT 1 FROM cloudflare_accounts ca
        WHERE ca.id = json_extract(je.value, '$.accountId')
          AND ca.organization_id = OLD.organization_id
          AND LOWER(ca.cf_account_id) = LOWER(json_extract(je.value, '$.cfAccountId'))
          AND ca.auth_type = 'oauth'
          AND ca.connection_origin = 'broker'
          AND ca.broker_installation_id = OLD.installation_id
          AND ca.oauth_connection_id IS NULL
          AND ca.status = json_extract(je.value, '$.expectedStatus')
          AND ca.last_oauth_claim_id = OLD.claim_id
          AND ca.updated_at = NEW.consumed_at
      )
      OR EXISTS (
        SELECT 1 FROM cloudflare_oauth_connection_accounts j
        WHERE j.cloudflare_account_id = json_extract(je.value, '$.accountId')
          AND j.organization_id = OLD.organization_id
          AND j.is_primary_for_account = 1
      )
    );
END;

-- 3) Trailing Zero-Row Commit Verifier Trigger (Catches Case 6B: side-effects mutated or claim still open without terminal consume)
CREATE TRIGGER IF NOT EXISTS trg_oauth_confirm_commit_verifier_insert
BEFORE INSERT ON oauth_confirm_commit_verifier
BEGIN
  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_ACCOUNT_WITHOUT_CONSUME')
  WHERE EXISTS (
    SELECT 1 FROM cloudflare_accounts ca
    WHERE ca.organization_id = NEW.organization_id AND ca.last_oauth_claim_id = NEW.claim_id
  ) AND NOT EXISTS (
    SELECT 1 FROM cloudflare_oauth_pending p
    WHERE NEW.pending_table = 'cloudflare_oauth_pending'
      AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
      AND p.consumed_at = NEW.commit_now_iso AND p.quarantined_at IS NULL
    UNION ALL
    SELECT 1 FROM broker_oauth_pending p
    WHERE NEW.pending_table = 'broker_oauth_pending'
      AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
      AND p.consumed_at = NEW.commit_now_iso AND p.quarantined_at IS NULL
  );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_CONN_WITHOUT_CONSUME')
  WHERE EXISTS (
    SELECT 1 FROM cloudflare_oauth_connections c
    WHERE c.organization_id = NEW.organization_id AND c.last_oauth_claim_id = NEW.claim_id
  ) AND NOT EXISTS (
    SELECT 1 FROM cloudflare_oauth_pending p
    WHERE NEW.pending_table = 'cloudflare_oauth_pending'
      AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
      AND p.consumed_at = NEW.commit_now_iso AND p.quarantined_at IS NULL
  );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_LINK_WITHOUT_CONSUME')
  WHERE EXISTS (
    SELECT 1 FROM cloudflare_oauth_connection_accounts j
    WHERE j.organization_id = NEW.organization_id AND j.last_oauth_claim_id = NEW.claim_id
  ) AND NOT EXISTS (
    SELECT 1 FROM cloudflare_oauth_pending p
    WHERE NEW.pending_table = 'cloudflare_oauth_pending'
      AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
      AND p.consumed_at = NEW.commit_now_iso AND p.quarantined_at IS NULL
  );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_TERMINAL_PENDING_TRANSITION_FAILED')
  WHERE (
    NEW.pending_table = 'cloudflare_oauth_pending'
    AND EXISTS (
      SELECT 1 FROM cloudflare_oauth_pending p
      WHERE p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
        AND p.claim_id = NEW.claim_id AND p.consumed_at IS NULL
    )
  ) OR (
    NEW.pending_table = 'broker_oauth_pending'
    AND EXISTS (
      SELECT 1 FROM broker_oauth_pending p
      WHERE p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
        AND p.claim_id = NEW.claim_id AND p.consumed_at IS NULL
    )
  );

  -- Clean valid commit OR legitimate lease-lost 0-mutation run: keep table permanently empty
  SELECT RAISE(IGNORE);
END;
```

*(Note: Notice in `trg_cf_oauth_pending_atomic_consume`, direct accounts hold `connection_origin = 'direct'` per `0014:92` default `'direct'`, whereas `broker` accounts hold `connection_origin = 'broker'` per `0014:104`/`broker.ts:305`.)*

### 4.3 Executable-Level Statement Sequences for Final `DB.batch()` (`[PROPOSED CORRECTION]`)

- **Shared `<directClaimFence>`:**
  ```sql
  EXISTS (
    SELECT 1 FROM cloudflare_oauth_pending p
    WHERE p.id = :pendingId AND p.organization_id = :orgId AND p.user_id = :userId
      AND p.claim_id = :claimId AND p.claim_expires_at > :commitNowIso
      AND p.consumed_at IS NULL AND p.quarantined_at IS NULL AND p.expires_at > :commitNowIso
      AND p.encrypted_access_token NOT IN ('[CONSUMED]', '[QUARANTINED]', '[REVOKED]')
  )
  ```
- **Shared `<brokerClaimFence>`:** Same predicate against `broker_oauth_pending p`, PLUS when `creds.source === 'database'`:
  ```sql
  AND EXISTS (
    SELECT 1 FROM broker_installations bi
    WHERE bi.installation_id = :instId
      AND (bi.organization_id IS NULL OR bi.organization_id = :orgId)
      AND bi.status = 'verified' AND bi.revoked_at IS NULL
      AND bi.deactivated_by IS NULL AND bi.rotation_state != 'recovery_required'
  )
  ```
- **Note on `cloudflare_accounts` `UPDATE` (Direct & Broker):** Trigger `trg_cf_accounts_oauth_ptr_update` (`B.0.2:995-1025`) fires `BEFORE UPDATE OF oauth_connection_id, auth_type, connection_origin, organization_id`. Therefore:
  - In **Direct OAuth** Step 1 (`cloudflare_accounts` `INSERT`/`UPDATE`), `INSERT` writes `oauth_connection_id = NULL, connection_origin = 'direct', auth_type = 'oauth', last_oauth_claim_id = :claimId, updated_at = :commitNowIso`; existing-row `UPDATE` **omits `oauth_connection_id`** from `SET` (only setting `connection_origin = 'direct', auth_type = 'oauth'`, tokens, `last_oauth_claim_id = :claimId`, `updated_at = :commitNowIso`), letting Step 5's promotion trigger (`9.3`) set `oauth_connection_id = :connectionId` atomically.
  - In **Broker OAuth** Step 1 (per chosen account): if the existing account currently holds a primary junction link (`connection_origin = 'direct'`), emit an explicit demotion statement **first**:
    ```sql
    UPDATE cloudflare_oauth_connection_accounts
       SET is_primary_for_account = 0,
           link_status = 'superseded',
           updated_at = :commitNowIso
     WHERE organization_id = :orgId
       AND cloudflare_account_id = :acctId
       AND is_primary_for_account = 1
       AND <brokerClaimFence>;
    ```
    Trigger `9.3` (`B.0.2:913-944`) clears `cloudflare_accounts.oauth_connection_id = NULL` automatically, so the subsequent `UPDATE cloudflare_accounts SET auth_type = 'oauth', connection_origin = 'broker', broker_installation_id = :instId, ..., last_oauth_claim_id = :claimId, updated_at = :commitNowIso WHERE id = :acctId AND organization_id = :orgId AND LOWER(cf_account_id) = LOWER(:cfAcctId) AND <brokerClaimFence>` satisfies Trigger `9.4` cleanly (`0` constraint errors, and `is_primary_for_account = 1` stays `0`!). If `Step 2` (`cloudflare_accounts` `UPDATE`) later matches `0` rows or fails, `trg_broker_oauth_pending_atomic_consume` or `trg_oauth_confirm_commit_verifier_insert` aborts and rolls back the demotion too!

- **Exact Batch Array Layout (`k+2` statements):**
  - **Direct OAuth (`/api/accounts/oauth/confirm`):**
    - `0..M-1`: `cloudflare_accounts` `INSERT ... SELECT ... WHERE NOT EXISTS (...) AND <directClaimFence>` or `UPDATE ... WHERE id = :acctId AND organization_id = :orgId AND LOWER(cf_account_id) = LOWER(:cfAcctId) AND <directClaimFence>` (`last_oauth_claim_id = :claimId, updated_at = :commitNowIso`)
    - `M`: `cloudflare_oauth_connections` `INSERT ... SELECT ... WHERE <directClaimFence>` or `UPDATE ... WHERE id = :connId AND organization_id = :orgId AND user_id = :userId AND <directClaimFence>` (`status = 'connected'`, `last_oauth_claim_id = :claimId, updated_at = :commitNowIso`)
    - `M+1..M+M`: For each account, demote any prior `is_primary_for_account = 1` link (when `connection_id != :connId` or superseded) fenced by `<directClaimFence>`
    - `M+M+1..M+2M`: For each account, `INSERT`/`UPDATE` junction link (`is_primary_for_account = 0, last_oauth_claim_id = :claimId, updated_at = :commitNowIso`) fenced by `<directClaimFence>`
    - `M+2M+1`: Promote all `M` target links (`SET is_primary_for_account = 1, last_oauth_claim_id = :claimId, updated_at = :commitNowIso WHERE organization_id = :orgId AND connection_id = :connId AND cloudflare_account_id IN (...) AND <directClaimFence>`) -> Trigger `9.3` sets `cloudflare_accounts.oauth_connection_id = :connId`
    - `k-1`: `INSERT INTO audit_logs (id, organization_id, actor_user_id, action, resource_type, resource_id, status, ip_address, details_json, created_at) SELECT ..., :commitNowIso FROM (SELECT 1) WHERE <directClaimFence>`
    - `k`: `UPDATE cloudflare_oauth_pending SET consumed_at = :commitNowIso, claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL, encrypted_access_token = '[CONSUMED]', access_token_iv = '', encrypted_refresh_token = NULL, refresh_token_iv = NULL, accounts_json = '[]', commit_manifest_json = :manifestJson WHERE id = :pendingId AND organization_id = :orgId AND user_id = :userId AND claim_id = :claimId AND claim_expires_at > :commitNowIso AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > :commitNowIso`
    - `k+1`: `INSERT INTO oauth_confirm_commit_verifier (pending_table, pending_id, organization_id, claim_id, commit_now_iso) VALUES ('cloudflare_oauth_pending', :pendingId, :orgId, :claimId, :commitNowIso)`
  - **Broker OAuth (`/api/accounts/broker/oauth/confirm`):**
    - `0..P-1`: Direct-to-broker link demotions + `cloudflare_accounts` `INSERT`/`UPDATE` (all with `last_oauth_claim_id = :claimId, updated_at = :commitNowIso`, fenced by `<brokerClaimFence>`)
    - `k-1`: `INSERT INTO audit_logs ... SELECT ..., :commitNowIso FROM (SELECT 1) WHERE <brokerClaimFence>`
    - `k`: `UPDATE broker_oauth_pending SET consumed_at = :commitNowIso, claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL, encrypted_access_token = '[CONSUMED]', access_token_iv = '', encrypted_refresh_token = NULL, refresh_token_iv = NULL, accounts_json = '[]', commit_manifest_json = :manifestJson WHERE id = :pendingId AND organization_id = :orgId AND user_id = :userId AND claim_id = :claimId AND claim_expires_at > :commitNowIso AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > :commitNowIso`
    - `k+1`: `INSERT INTO oauth_confirm_commit_verifier (pending_table, pending_id, organization_id, claim_id, commit_now_iso) VALUES ('broker_oauth_pending', :pendingId, :orgId, :claimId, :commitNowIso)`

- **Post-Batch Resolution Rules (`[PROPOSED CORRECTION]`):**
  - If `DB.batch()` throws **`ATOMIC_COMMIT_*`** or SQLite constraint error: `DB.batch()` already rolled back `0..k+1` to 0% mutation; check if lease still belongs to `:claimId`; release `claim_id` cleanly only on recoverable DB errors (or leave to quarantine if integrity mismatch indicates tampered state), audit safely without secrets, and return `500 OAUTH_CONFIRM_PERSISTENCE_FAILED`.
  - If `DB.batch()` resolves cleanly: check `batchResults[k].meta.changes`:
    - `=== 1`: Verifier confirmed **100%** of manifest invariants (`connection`, `M` accounts, `M` primary links, `audit_logs`, terminal scrub) committed atomically! Return `201`.
    - `=== 0`: Verifier already proved **0 rows** were mutated by this `:claimId` and lease was lost/expired (`claim_id != :claimId` or `consumed_at IS NOT NULL`); return **`409 OAUTH_CONFIRM_LEASE_LOST`** (or `409 PENDING_OAUTH_QUARANTINED` if quarantined concurrently).

---

## 5. Track A — Failure-Injection Matrix

`[PROPOSED CORRECTION]` All **10 mandatory failure-injection tests** across direct and broker flows:

| Test ID | Flow Scope | Injected Failure / Race Inside `DB.batch()` | Enforcing Trigger / Guard | Required Post-Rollback State & HTTP Outcome |
| :--- | :--- | :--- | :--- | :--- |
| **`TC-A-01`** | Direct (`cloudflare_accounts`) | `cloudflare_accounts` `UPDATE` matches `0` rows (deleted or `cf_account_id` drifted) while `claim_id` is still active (`changes = 0` on `stmt_0`) | `trg_cf_oauth_pending_atomic_consume` (`ATOMIC_COMMIT_ACCOUNT_COUNT_MISMATCH`) | Entire `DB.batch()` rolls back (`0` connections, `0` links, `0` audit logs); pending stays `CLAIMED` (then released to `PENDING`); returns `500`. *(Verified in `:memory:` `node:sqlite`)* |
| **`TC-A-02`** | Direct (`cloudflare_oauth_connections`) | `cloudflare_oauth_connections` `UPDATE` matches `0` rows while account/link statements run | `trg_cf_oauth_pending_atomic_consume` (`ATOMIC_COMMIT_CONNECTION_MISSING`) | Entire `DB.batch()` rolls back (`0` account/link/audit writes); pending row unconsumed; returns `500`. |
| **`TC-A-03`** | Direct (`cloudflare_oauth_connection_accounts` Step 3 -> Step 5) | Step 3 demotes old primary link `lnk_old` (`is_primary_for_account = 0`), Step 5 promotes nonexistent/wrong link (`0` rows or wrong account) | `trg_cf_oauth_pending_atomic_consume` (`ATOMIC_COMMIT_LINK_INVARIANT_FAILED`) | `lnk_old` restored intact (`is_primary_for_account = 1, link_status = 'active'`), `conn_new` absent, pending unconsumed. *(Verified as Case A in `:memory:` `node:sqlite`)* |
| **`TC-A-04`** | Direct (`audit_logs`) | `audit_logs` `INSERT` fails constraint or affects `0` rows (e.g., wrong timestamp or omitted) | `trg_cf_oauth_pending_atomic_consume` (`ATOMIC_COMMIT_AUDIT_MISSING`) | Entire `DB.batch()` rolls back; `0` accounts/connections/links committed; pending unconsumed; returns `500`. |
| **`TC-A-05`** | Direct (`stmt_k` terminal `UPDATE`) | Pending terminal `UPDATE` affects `0` rows (`meta.changes === 0`) *after* `stmt_0` already mutated `cloudflare_oauth_connections` | `trg_oauth_confirm_commit_verifier_insert` (`ATOMIC_COMMIT_PARTIAL_CONN_WITHOUT_CONSUME` / `TERMINAL_PENDING_TRANSITION_FAILED`) | Entire `DB.batch()` rolls back; `cloudflare_oauth_connections` & `accounts` `0%` mutated. *(Verified in `:memory:` `node:sqlite`)* |
| **`TC-A-06`** | Direct (Incomplete Statement Set) | Caller builds partial `DB.batch()` omitting Step 5 link promotion, `audit_logs`, or `stmt_k` terminal pending `UPDATE` | `trg_cf_oauth_pending_atomic_consume` (`LINK_COUNT_MISMATCH` / `AUDIT_MISSING`) or `trg_oauth_confirm_commit_verifier_insert` (`PARTIAL_*`) | `DB.batch()` throws & rolls back 100% (`0` partial rows left committed). *(Verified as Case D in `:memory:` `node:sqlite`)* |
| **`TC-A-07`** | Direct & Broker (Stale / Stolen Lease) | Caller A stalls past `30s`; Caller B steals lease and commits (`201`). Caller A resumes and executes `DB.batch()` (`0..k+1`) | `<claimFence>` yields `0` changes everywhere; `trg_oauth_confirm_commit_verifier_insert` executes `RAISE(IGNORE)` (`0` rows inserted into verifier) | `DB.batch()` returns `[0,...,0]` with zero error; `consumeChanges === 0`; Caller A returns `409 OAUTH_CONFIRM_LEASE_LOST`; Caller B's data untouched. *(Verified in `:memory:` `node:sqlite`)* |
| **`TC-A-08`** | Broker (`broker_accounts` multi-account `0`-row) | Selected `[acct1, acct2]`; `acct1` updates (`1`), `acct2` matches `0` rows (or `FK`/`UNIQUE` error) | `trg_broker_oauth_pending_atomic_consume` (`ATOMIC_COMMIT_ACCOUNT_COUNT_MISMATCH`) | `acct1`, `audit_logs`, and `broker_oauth_pending` all rolled back cleanly; pending preserved for retry. *(Verified as Case B2 in `:memory:` `node:sqlite`)* |
| **`TC-A-09`** | Broker (`direct` -> `broker` conversion) | (a) Valid conversion of direct OAuth `acct1` via broker; (b) Step 1 demotes `lnk_old`, Step 2 `cloudflare_accounts` `UPDATE` matches `0` rows | `9.3` clears `oauth_connection_id` on (a); `trg_broker_oauth_pending_atomic_consume` aborts (b) | (a) `connection_origin = 'broker', oauth_connection_id = NULL, lnk_old.link_status = 'superseded'` (`201`); (b) rolls back `lnk_old` to `active` primary! *(Case B1 verified in `:memory:` `node:sqlite`)* |
| **`TC-A-10`** | Broker (Concurrent Installation Revocation / Deactivation) | `broker_installations.status` flips to `'revoked'` during probe before `DB.batch()` | `<brokerClaimFence>` (`0` rows) AND `trg_broker_oauth_pending_atomic_consume` (`ATOMIC_COMMIT_INSTALLATION_INVALID`) | `0` rows written across accounts/audit/pending; deactivated installation never mints connected accounts (`403`/`409`). |

---

## 6. Track B — Quarantine/Claim Race Analysis

### 6.1 Ordering Trace & Race Proof (`[VERIFIED FACT]` + `[PROPOSED CORRECTION]`)

#### Finding `HIGH-B1-06`: Pre-Claim Quarantine in `B.0.5` Can Clobber an Active `CLAIMED` Lease
- **Severity:** **High**
- **Evidence:** `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md:142-144, 168-171`; `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md:825-839, 875-885`; `src/worker/routes/accounts.ts:2099, 2181`; `src/worker/routes/broker.ts:1639-1656, 1737-1748`.
- **Technical Impact:** `[VERIFIED FACT]` Under `B.0.5:168-171`, structural payload validation runs *before* `Step 3 — Atomic Claim Acquisition` (`B.0.5:172`), and on failure executes a quarantine `UPDATE` predicated only on `WHERE id = ? AND organization_id = ? AND quarantined_at IS NULL AND consumed_at IS NULL` (`B.0.4:838` carried forward at `B.0.5:170`).
  1. **Active-Claim Clobber Race:** If Request A (`POST /confirm`) passes Step 2 and holds an active `CLAIMED` lease (`claim_id = 'A', claim_expires_at > now`) while executing probes, and Request B (`GET /pending/:token`, a stale admin retry, or a concurrent `POST /confirm`) sees or triggers a pre-claim quarantine condition (e.g., payload error or bug), Request B's un-fenced `UPDATE` lacks `(claim_id IS NULL OR claim_expires_at <= :nowIso)` — overwriting Request A's active `CLAIMED` lease with `[QUARANTINED]` while leaving `claim_id = 'A'` (which fails `0039`'s `CHECK (quarantined_at IS NULL OR claim_id IS NULL)` with a 500 error, or if it unconditionally sets `claim_id = NULL`, silently wipes Request A's tokens mid-flight before Request A's `DB.batch()`!).
  2. **Non-Atomic `oauth_reconciliation_issues` Insert:** `B.0.5:170` writes the quarantine `UPDATE` and `oauth_reconciliation_issues` insert as separate steps without fencing the issue insert on `quarantined_at = :nowIso` in the same `DB.batch()`, allowing a concurrent caller that lost the quarantine race to record duplicate/stale issues or audit logs, or to skip creating the issue if the worker crashed between the two queries.
- **Required Correction:** `[PROPOSED CORRECTION]` Adopt **Option 2** (Section 6.2) with claim-excluding conditional pre-claim quarantine on `GET /pending` / `POST /confirm` Step 2 + **mandatory post-claim structural & decrypt re-validation under `claim_id`** on `POST /confirm` Step 4 + atomic `DB.batch()` pairing quarantine `UPDATE` and conditional `INSERT INTO oauth_reconciliation_issues`.
- **Verification Method:** Race tests `TC-B-01`..`TC-B-09` (Section 7.2) + Case C `:memory:` `node:sqlite` verification.

### 6.2 Option 1 vs. Option 2 Evaluation (`[PROPOSED CORRECTION]`)

| Architecture Option | Execution Order | Compatibility With `GET /pending/:token` | Behavior Under Malformed vs. Valid Concurrent Traffic | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Option 1: Acquire Claim Before Structural Validation** | Lookup -> Acquire `claim_id` -> Validate `accounts_json` / scope JSON -> Quarantine under `claim_id` (or release on `GET`) | **Poor / Broken for `GET`:** `GET /pending` either acquires & releases write locks on every UI render (blocking concurrent `POST /confirm` with `409` during page load/reload) OR omits `GET` quarantine (violating fail-closed `GET` `422` contract). | `POST` serializes early, but turning read-only `GET /pending/:token` into a mutating lease-holder degrades UX and introduces lease-release failure windows. | **Rejected** |
| **Option 2: Conditional Claim-Exclusive Quarantine + Post-Claim Re-Validation (SELECTED)** | **On `GET /pending`:** Lookup -> Terminal/Expiry checks -> Validate payload -> If invalid, `DB.batch()` conditional quarantine `WHERE ... AND (claim_id IS NULL OR claim_expires_at <= :nowIso)` + atomic `oauth_reconciliation_issues`.<br>**On `POST /confirm`:** Lookup -> Pre-claim structural check (same claim-safe conditional quarantine) -> Acquire `claim_id` (`PENDING -> CLAIMED`) -> **Re-validate payload & decrypt under `claim_id`** -> Recoverable checks (release `claim_id` on `400`/`404`/`409`) -> Probes -> Claim-fenced `DB.batch()`. | **Clean:** Valid `GET /pending/:token` executes **zero** writes and never locks out `POST /confirm`. Malformed `GET` quarantines safely iff unclaimed/stale-claimed, or returns `409 OAUTH_CONFIRM_IN_PROGRESS` if an active confirm holds the lease! | A pre-claim quarantine **can never overwrite an active `CLAIMED` row**: `WHERE ... AND (claim_id IS NULL OR claim_expires_at <= :nowIso)` returns `0` changes while active claim runs; post-claim validation/decryption failures (`CLAIMED -> QUARANTINED`) execute strictly under `WHERE ... AND claim_id = :claimId`. | **SELECTED (Authoritative)** |

### 6.3 Exact Authoritative Ordering & Atomic Quarantine Batch SQL (`[PROPOSED CORRECTION]`)

1. **`GET /api/accounts/oauth/pending/:token` & `GET /api/accounts/broker/oauth/pending/:token`:**
   - **Step 1 (Lookup):** `SELECT * FROM <table> WHERE token_hash = :tokenHash AND organization_id = :orgId AND user_id = :userId`.
   - **Step 2 (Terminal/Expiry/Lease Check):**
     - Missing -> `404`.
     - `quarantined_at !== null` -> `409 PENDING_OAUTH_QUARANTINED`.
     - `consumed_at !== null` -> `404` (`PENDING_OAUTH_ALREADY_CONSUMED`).
     - `expires_at <= nowIso` -> `404` (`PENDING_OAUTH_EXPIRED`; never quarantine an already-expired row on runtime `GET`).
     - If `claim_id !== null && claim_expires_at > nowIso` -> return **`409 OAUTH_CONFIRM_IN_PROGRESS`** without touching tokens or running quarantine checks!
   - **Step 3 (Strict Structural Zod Validation):** Validate `accounts_json` (plus scope/capability JSON arrays on broker). On failure -> execute **Conditional Pre-Claim Quarantine `DB.batch()`**:
     ```sql
     -- [DESIGN ONLY] Atomic Conditional Quarantine Batch (Direct & Broker; substitute scope defaults by table)
     -- Stmt 0: Conditional quarantine (CANNOT override live CLAIMED lease!)
     UPDATE cloudflare_oauth_pending
        SET quarantined_at = :qNowIso,
            quarantine_reason = :reason,
            consumed_at = :qNowIso,
            claim_id = NULL,
            claimed_at = NULL,
            claim_expires_at = NULL,
            encrypted_access_token = '[QUARANTINED]',
            access_token_iv = '',
            encrypted_refresh_token = NULL,
            refresh_token_iv = NULL,
            accounts_json = '[]',
            scope_grant_status = 'unknown_unconfirmed',
            scope_response_provenance = 'unknown',
            scope_confirmed_by_provider = 0,
            needs_user_attention = 1
      WHERE id = :pendingId
        AND organization_id = :orgId
        AND user_id = :userId
        AND consumed_at IS NULL
        AND quarantined_at IS NULL
        AND expires_at > :qNowIso
        AND (claim_id IS NULL OR claim_expires_at <= :qNowIso);

     -- Stmt 1: Secret-free reconciliation issue created IFF Stmt 0 won this exact quarantine timestamp
     INSERT INTO oauth_reconciliation_issues (
       id, run_id, organization_id, source_table, source_id, cf_account_id, issue_code, raw_evidence_json, resolution_status, created_at
     )
     SELECT :issueId, NULL, :orgId, 'cloudflare_oauth_pending', :pendingId, NULL, :reason, :safeEvidenceJson, 'open', :qNowIso
     WHERE EXISTS (
       SELECT 1 FROM cloudflare_oauth_pending p
       WHERE p.id = :pendingId AND p.organization_id = :orgId AND p.quarantined_at = :qNowIso
     ) AND NOT EXISTS (
       SELECT 1 FROM oauth_reconciliation_issues ori
       WHERE ori.source_table = 'cloudflare_oauth_pending' AND ori.source_id = :pendingId AND ori.issue_code = :reason AND ori.resolution_status = 'open'
     );

     -- Stmt 2: Atomic audit log (secret-free) IFF Stmt 0 won
     INSERT INTO audit_logs (id, organization_id, actor_user_id, action, resource_type, resource_id, status, ip_address, details_json, created_at)
     SELECT :auditId, :orgId, :userId, 'account.pending_oauth_quarantined', 'cloudflare_oauth_pending', :pendingId, 'failure', :ip, :safeAuditDetailsJson, :qNowIso
     WHERE EXISTS (
       SELECT 1 FROM cloudflare_oauth_pending p
       WHERE p.id = :pendingId AND p.organization_id = :orgId AND p.quarantined_at = :qNowIso
     );
     ```
     *(On `broker_oauth_pending`, substitute `scope_grant_status = 'unknown_omitted'` and omit direct-only scope columns that do not exist on `broker_oauth_pending`.)*
   - Check `batchResults[0].meta.changes`:
     - If `1`: return **`422 PENDING_OAUTH_PAYLOAD_INVALID`**.
     - If `0`: re-read row status (`SELECT consumed_at, quarantined_at, claim_id, claim_expires_at, expires_at`): return **`409 OAUTH_CONFIRM_IN_PROGRESS`** (if live claim won the microsecond race), **`409 PENDING_OAUTH_QUARANTINED`** (if concurrent caller already quarantined it), or `404` (if consumed/expired). **Never** mint duplicate issues or `422` after clobbering a winner!

2. **`POST /api/accounts/oauth/confirm` & `POST /api/accounts/broker/oauth/confirm`:**
   - **Step 1 (Lookup + Terminal/Expiry Check):** Missing/`consumed` -> `404`; `quarantined` -> `409`; `expired` -> `404`; active `claim_id && claim_expires_at > nowIso` -> `409 OAUTH_CONFIRM_IN_PROGRESS`.
   - **Step 2 (Pre-Claim Structural Payload Check):** Validate Zod schema on `accounts_json` (and broker arrays). On failure -> run the exact Conditional Pre-Claim Quarantine `DB.batch()` above (`WHERE ... (claim_id IS NULL OR claim_expires_at <= :qNowIso)`).
   - **Step 3 (Atomic Claim Acquisition `PENDING -> CLAIMED`):** `UPDATE ... SET claim_id = :claimId, claimed_at = :claimNowIso, claim_expires_at = :claimExpiresIso, claim_attempts = claim_attempts + 1 WHERE ... AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > :claimNowIso AND (claim_id IS NULL OR claim_expires_at <= :claimNowIso) RETURNING *`. (`null` -> re-`SELECT` and return `409 OAUTH_CONFIRM_IN_PROGRESS` / `409 PENDING_OAUTH_QUARANTINED` / `404`).
   - **Step 4 (Claim-Held Post-Claim Re-Validation, Recoverable Checks, Decryption, Probes & Lease Check):**
     - **Re-validate** `claimedRow.accounts_json` against Zod *on the returned `claimedRow`* (defends against any edge case where stale-claimed row was dirty before Step 3); if invalid -> run **Claim-Held Quarantine `DB.batch()` (`CLAIMED -> QUARANTINED`, `WHERE id = :pendingId AND claim_id = :claimId`)** -> `422`.
     - **Recoverable checks** (`chosenAccounts.length === 0` -> `400`, `targetAccountId` missing -> `404`, `CLOUDFLARE_ACCOUNT_MISMATCH` -> `409`, inactive broker installation -> `403`, `OAUTH_DOWNGRADE_BLOCKED` -> `409`): **release claim (`CLAIMED -> PENDING`)** (`WHERE id = :pendingId AND organization_id = :orgId AND claim_id = :claimId AND consumed_at IS NULL AND quarantined_at IS NULL`) and preserve tokens intact.
     - **Decryption:** `decryptSecretWithEnv()` on `encrypted_access_token` (and `encrypted_refresh_token` if present). On failure -> execute **Claim-Held Quarantine `DB.batch()` (`CLAIMED -> QUARANTINED`)** with `quarantine_reason = 'PENDING_DECRYPT_FAILED'` (`422 PENDING_OAUTH_DECRYPT_FAILED`).
     - **Outbound Cloudflare HTTP Probes + Lease Renewal Check (`< 8s`):** If unexpected transient probe exception throws -> release claim (`CLAIMED -> PENDING`) and return `502`/`500`; if `extendPendingClaimLease()` returns `changes !== 1` -> abort with `409 OAUTH_CONFIRM_LEASE_LOST`.
   - **Step 5 (Atomic Final Commit `DB.batch()`, `CLAIMED -> CONSUMED`):** Execute Section 4.3 `DB.batch()` ending in `stmt_k` + `stmt_{k+1}` (`oauth_confirm_commit_verifier`).

---

## 7. Track B — Corrected State-Transition Model

### 7.1 Complete Authoritative Preconditions for All 7 Transitions (+ `CONSUMED -> PURGED`) (`[PROPOSED CORRECTION]`)

| # | Transition | Trigger / Caller | Mandatory SQL `WHERE` Preconditions | Mandatory Atomic Side Effects & Scrubbing | Failure / Contention Behavior |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **`PENDING -> CLAIMED`** | `POST /confirm` Step 3 | `token_hash = :hash AND organization_id = :org AND user_id = :user AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > :now AND encrypted_access_token NOT IN ('[CONSUMED]','[QUARANTINED]','[REVOKED]') AND (claim_id IS NULL OR claim_expires_at <= :now)` | Sets `claim_id = :claimId`, `claimed_at = :now`, `claim_expires_at = :now + 30s`, `claim_attempts = claim_attempts + 1`. Ciphertext & IV remain intact. | `0` rows -> re-select status -> `409 OAUTH_CONFIRM_IN_PROGRESS` / `409 QUARANTINED` / `404`. |
| **2** | **`PENDING -> QUARANTINED`** | Migration `0039` Step 4/6 OR `GET /pending` / `POST /confirm` Step 2 (pre-claim) | `id = :id AND organization_id = :org AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > :now AND (claim_id IS NULL OR claim_expires_at <= :now)` | Clears `claim_id/claimed_at/claim_expires_at = NULL`, sets `quarantined_at = consumed_at = :now`, `encrypted_access_token = '[QUARANTINED]'`, `access_token_iv = ''`, refresh `= NULL`, `accounts_json = '[]'`, conservative unknown scope fields (`unknown_unconfirmed` direct / `unknown_omitted` broker), + atomic secret-free `oauth_reconciliation_issues` & `audit_logs`. | `0` rows -> active claim or terminal state won; do **not** emit issue; return `409 OAUTH_CONFIRM_IN_PROGRESS` / `409 QUARANTINED` / `404`. |
| **3** | **`CLAIMED -> CONSUMED`** | `POST /confirm` Step 5 (`stmt_k` inside `DB.batch()`) | `id = :id AND organization_id = :org AND user_id = :user AND claim_id = :claimId AND claim_expires_at > :commitNow AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > :commitNow` | Must pass `trg_*_oauth_pending_atomic_consume` + `trg_oauth_confirm_commit_verifier_insert` (connection, exact manifest accounts, primary links, audit log); clears `claim_id/claimed_at/claim_expires_at = NULL`, scrubs tokens (`[CONSUMED]`, `''`, `NULL`, `'[]'`), records `commit_manifest_json`. | Any invariant failure calls `RAISE(ABORT)` -> `ROLLBACK`; `0` changes + `0` mutations returns `409 OAUTH_CONFIRM_LEASE_LOST`. |
| **4** | **`CLAIMED -> QUARANTINED`** | `POST /confirm` Step 4 (`PENDING_DECRYPT_FAILED` or post-claim Zod failure) | `id = :id AND organization_id = :org AND user_id = :user AND claim_id = :claimId AND consumed_at IS NULL AND quarantined_at IS NULL` | Same full quarantine scrub (`claim_id = NULL`, `[QUARANTINED]`, `''`, `NULL`, `'[]'`, conservative scope) + atomic `oauth_reconciliation_issues` + `audit_logs` in one `DB.batch()`. | `0` rows -> lease was already stolen/expired -> return `409 OAUTH_CONFIRM_LEASE_LOST` without writing issue. |
| **5** | **`CLAIMED -> PENDING`** | `POST /confirm` Step 4 (recoverable `400`/`404`/`409` or probe `502` / batch rollback) OR passive TTL expiry (`claim_expires_at <= now`) | `id = :id AND organization_id = :org AND claim_id = :claimId AND consumed_at IS NULL AND quarantined_at IS NULL` | Sets `claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL`. Preserves tokens & `accounts_json` untouched for retry. *(Passive TTL allows next `PENDING -> CLAIMED` CAS after `30s`.)* | `0` rows -> harmless if lease already lost/expired. |
| **6** | **`CLAIMED -> EXPIRED`** *(Clock Boundary)* | Clock advances past `expires_at` (`expires_at <= :now`) even if `claim_id` remained non-NULL from crash | Predicate-evaluated terminal state: `consumed_at IS NULL AND quarantined_at IS NULL AND expires_at <= :now` | Never transitions to `QUARANTINED` at runtime; `PENDING -> CLAIMED` and `CLAIMED -> CONSUMED` both reject `expires_at <= :now` (`404` / zero-mutation abort). | Eligible directly for `auth-cleanup` deletion (`EXPIRED -> PURGED`). |
| **7** | **`QUARANTINED -> PURGED`** *(and `CONSUMED -> PURGED`)* | `auth-cleanup.ts` bounded scheduled job (`LIMIT 500`, max `10` batches) | `QUARANTINED`: `quarantined_at IS NOT NULL AND quarantined_at <= :cutoff7dIso`<br>`CONSUMED`: `consumed_at IS NOT NULL AND quarantined_at IS NULL AND (consumed_at <= :cutoff24hIso OR expires_at <= :now)` *(Active `CLAIMED` rows where `expires_at > :now` are NEVER matched!)* | `DELETE` pending row only; **`oauth_reconciliation_issues` rows are permanently preserved** (foreign-key independent audit trail). | Bounded batches prevent D1 transaction limits; next run resumes cleanly. |

### 7.2 Quarantine vs. Claim Race-Condition Test Matrix (`[PROPOSED CORRECTION]`)

All **9 required race tests** spanning both `cloudflare_oauth_pending` (`direct`) and `broker_oauth_pending` (`broker`):

| Test ID | Flows Covered | Concurrent Actors / Timing | Required Pass Assertions |
| :--- | :--- | :--- | :--- |
| **`TC-B-01`** | Direct + Broker | `GET /pending/:token` hits malformed payload while concurrent `POST /confirm` already holds live `CLAIMED` lease (`claim_expires_at > now`) | `GET` sees live claim (or its conditional quarantine `UPDATE` matches `0` rows because of `(claim_id IS NULL OR claim_expires_at <= :now)`); **0** `oauth_reconciliation_issues` written; **active `CLAIMED` row stays intact**; `GET` returns `409 OAUTH_CONFIRM_IN_PROGRESS`. *(Verified as Case C in `:memory:` `node:sqlite`)* |
| **`TC-B-02`** | Direct + Broker | Concurrent `GET /pending/:token` and `POST /confirm` both arrive on unclaimed malformed `PENDING` row | Strictly **1** conditional quarantine batch matches `changes === 1`; strictly **1** `oauth_reconciliation_issues` row created; loser returns `409 PENDING_OAUTH_QUARANTINED` (not a crash/CHECK error or duplicate issue). |
| **`TC-B-03`** | Direct + Broker | Pre-claim malformed quarantine succeeds (`1`), followed by concurrent stale-cache `POST /confirm` attempting Step 3 claim | Step 3 `WHERE ... quarantined_at IS NULL AND encrypted_access_token NOT IN ('[QUARANTINED]', ...)` matches `0` rows; re-select returns `409 PENDING_OAUTH_QUARANTINED`; zero decryption/HTTP probes run. |
| **`TC-B-04`** | Direct + Broker | Caller A holds `CLAIMED` lease on row with valid schema but **corrupted ciphertext**; Caller B hits `GET /pending` concurrently | Caller B returns `409 OAUTH_CONFIRM_IN_PROGRESS` (never clobbers Caller A); Caller A executes `CLAIMED -> QUARANTINED` (`WHERE claim_id = :A`), records secret-free `PENDING_DECRYPT_FAILED` issue, scrubs tokens, returns `422`. |
| **`TC-B-05`** | Direct + Broker | Caller A fails `decryptSecretWithEnv()` and stalls before quarantine `DB.batch()` past `30s`; Caller B acquires expired lease -> valid/also fails decrypt | Only current `claim_id` holder executes `CLAIMED -> QUARANTINED`; stale Caller A's `WHERE claim_id = :A` matches `0` rows, writes `0` issues, returns `409 OAUTH_CONFIRM_LEASE_LOST`. |
| **`TC-B-06`** | Direct + Broker | Recoverable `409 CLOUDFLARE_ACCOUNT_MISMATCH` / `409 OAUTH_DOWNGRADE_BLOCKED` during Step 4 while Caller B polls `GET /pending` | During Caller A's validation, `GET` returns `409 OAUTH_CONFIRM_IN_PROGRESS`; once Caller A releases (`CLAIMED -> PENDING`), `GET` succeeds `200` and retry `POST /confirm` succeeds `201`. |
| **`TC-B-07`** | Direct + Broker | Row already `EXPIRED` (`expires_at <= now`) with corrupted `accounts_json` or orphaned crash `claim_id` is hit by `GET /pending`, `POST /confirm`, and `auth-cleanup` | `GET` and `POST` both fail closed (`404 PENDING_OAUTH_EXPIRED`) **without quarantining** (`quarantined_at` remains `NULL`, `0` issues); `auth-cleanup` purges expired row cleanly (`EXPIRED -> PURGED`). |
| **`TC-B-08`** | Direct + Broker | Active `CLAIMED` row (`claim_expires_at > now`, `expires_at > now`) vs. concurrent `cleanupExpiredAuthRecords()` | Cleanup `DELETE` skips active `CLAIMED` row completely; `POST /confirm` completes `201`. |
| **`TC-B-09`** | Direct + Broker | `QUARANTINED` row `< 7d` vs `>= 7d` under `cleanupExpiredAuthRecords()` | `< 7d` preserved; `>= 7d` deleted from `*_oauth_pending` while `oauth_reconciliation_issues` evidence remains intact and secret-free (`0` ciphertext/IV leakage). |

---

## 8. Track C — Encryption Retirement Gate

### 8.1 Strengthening `B.0.5` §9.2 Against Partial/Deferred Verification (`[PROPOSED CORRECTION]`)

#### Finding `HIGH-C1-06`: Missing Explicit `verifiedPairs === 28` Accounting & Active-Claim Retirement Block
- **Severity:** **High**
- **Evidence:** `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md:455-475`; `src/worker/services/encryption-rotation.ts:29-43, 130-270, 544-598`.
- **Technical Impact:** `[VERIFIED FACT]`
  1. `B.0.5:468` defines `expectedPairCount: 28` on `SecretVerificationReport`, yet `ok` and `retireLegacyD1AutoKey()` (`:473`) assert only **`verifiedTables.length === 17 && failedRecords.length === 0 && tableErrors.length === 0`** without computing or asserting **`verifiedPairs === 28`** or accounting for every pair (`PairVerificationSummary`). For example, `project_git_triggers` has two pairs (`encrypted_webhook_secret` and `encrypted_github_token`); checking table presence alone does not guarantee all 28 pairs were actually evaluated.
  2. `B.0.5:466` properly instructs `rotateAllEncryptedSecrets()` to skip rows in active `CLAIMED` state (`claim_id IS NOT NULL AND claim_expires_at > now`, incrementing `deferredActiveClaims`), yet `B.0.5:473` does **not** require `retireLegacyD1AutoKey()` to block when `deferredActiveClaims > 0`. If `rotateAllEncryptedSecrets()` skipped a legacy `v1` pending row during an active `/confirm` lease and an operator immediately invoked `retireLegacyD1AutoKey()` before that `/confirm` committed (or if `verifyAllEncryptedSecrets()` ran concurrently with an in-flight lease that still held legacy `v1` ciphertext in Worker memory ready to write to `cloudflare_oauth_connections`), retiring `_wm_system_secrets.auto_encryption_key` / KV `system:auto_encryption_key` could orphan that credential!
- **Required Correction:** `[PROPOSED CORRECTION]` Enforce explicit **per-pair completeness accounting**, explicit **6-state pair classification**, **`verifiedPairs === 28`**, and **`deferredActiveClaims === 0`** inside `verifyAllEncryptedSecrets()`, `SecretVerificationReport`, and `retireLegacyD1AutoKey()`.
- **Verification Method:** Encryption test suite `TC-ENC-01`..`TC-ENC-15` (Section 9.2).

### 8.2 Authoritative `SecretVerificationReport` & 6-Category `verifiedPairs` Contract (`[PROPOSED CORRECTION]`)

```ts
// [DESIGN ONLY - NOT IMPLEMENTED] Authoritative Encryption Verification & Retirement Contract
export type PairVerificationClassification =
  | 'verified_decrypted'         // >= 1 active ciphertext decrypted cleanly (+ any valid nullable/sentinels); 0 failed, 0 deferred
  | 'verified_absent_nullable'   // table has rows, requiredWhenActive === false, all evaluated cells (NULL, NULL) or valid sentinels
  | 'verified_empty_table'       // table queried cleanly with 0 SQL errors and returned 0 rows (all declared pairs on empty table)
  | 'verified_terminal_sentinel' // all non-null cells in table match valid terminal sentinel rules ([CONSUMED]/[QUARANTINED]/[REVOKED])
  | 'deferred_active_claim'      // >= 1 row skipped due to active CLAIMED lease (claim_id IS NOT NULL AND claim_expires_at > now)
  | 'failed'                     // >= 1 decrypt error, half-populated pair, missing required pair, or unpaired sentinel
  | 'not_inspected';             // table query errored or aborted before inspecting this pair

export interface PairVerificationSummary {
  table: string;
  ciphertextColumn: string;
  ivColumn: string;
  inspected: boolean;            // true ONLY after table SELECT succeeded and loop evaluated this pair
  tableRowCount: number;
  decryptedRows: number;
  absentNullableRows: number;
  validSentinelRows: number;
  deferredActiveClaimRows: number;
  failedRows: number;
  // Completeness invariant enforced for every inspected pair:
  // decryptedRows + absentNullableRows + validSentinelRows + deferredActiveClaimRows + failedRows === tableRowCount
  completenessMatched: boolean;
  classification: PairVerificationClassification;
}

export interface SecretVerificationReport {
  ok: boolean;
  expectedTableCount: 17;
  expectedPairCount: 28;
  verifiedTables: string[];      // tables where EVERY pair is inspected, completenessMatched, failedRows === 0, deferredActiveClaimRows === 0
  verifiedPairs: number;         // count of PairVerificationSummary with inspected && completenessMatched && classification in verified_*
  deferredActiveClaims: number;  // total active CLAIMED rows observed across pending tables when checkActiveClaims enabled
  checkedCount: number;          // total active ciphertext cells decrypted
  legacyV1Count: number;
  v2Count: number;
  pairSummaries: PairVerificationSummary[]; // length === 28 ALWAYS
  failedRecords: SecretVerificationFailure[];
  tableErrors: Array<{ table: string; error: string }>;
}
```

#### Exact Rules for `verifiedPairs` Counting & Pair Completeness (`[PROPOSED CORRECTION]`)
1. **Never Count Declared-Only Pairs:** A pair MUST NEVER increment `verifiedPairs` simply because it exists in `ENCRYPTED_D1_INVENTORY` or because `SELECT` was attempted.
2. **Qualifying Classifications (`verifiedPairs`):** A `PairVerificationSummary` increments `verifiedPairs` **if and only if**:
   - `inspected === true`, AND
   - `completenessMatched === true` (`decryptedRows + absentNullableRows + validSentinelRows + deferredActiveClaimRows + failedRows === tableRowCount`), AND
   - `failedRows === 0`, AND
   - `deferredActiveClaimRows === 0`, AND
   - `classification` is one of `'verified_decrypted' | 'verified_absent_nullable' | 'verified_empty_table' | 'verified_terminal_sentinel'`.
3. **Non-Qualifying Classifications (Block Retirement):** Any pair classified as `'deferred_active_claim'`, `'failed'`, or `'not_inspected'` (including any table in `tableErrors` or completeness mismatch) MUST NOT increment `verifiedPairs` and sets `report.ok = false` when checking retirement readiness.
4. **Authoritative `retireLegacyD1AutoKey(env)` Gate (`[PROPOSED CORRECTION]`):**
   - Step 1: Require explicit `env.ENCRYPTION_KEY` passing `validateEncryptionKeyMaterial(configured, { strictProduction: isProductionRuntime(env) })`.
   - Step 2: Run `const report = await verifyAllEncryptedSecrets({ ...env, ENCRYPTION_KEY_PREVIOUS: undefined }, { checkActiveClaims: true })` (checking **only** primary `ENCRYPTION_KEY`, never `ENCRYPTION_KEY_PREVIOUS` or `_wm_system_secrets`!).
   - Step 3: **REFUSE & THROW** (without modifying `_wm_system_secrets` or KV `system:auto_encryption_key`) unless **ALL** conditions hold simultaneously:
     ```ts
     report.ok === true
     && report.tableErrors.length === 0
     && report.failedRecords.length === 0
     && report.deferredActiveClaims === 0
     && report.verifiedTables.length === 17
     && report.verifiedPairs === 28
     && report.pairSummaries.length === 28
     && report.pairSummaries.every((p) => p.inspected && p.completenessMatched)
     ```
   - Step 4: Only after the gate passes, delete `_wm_system_secrets` row `auto_encryption_key` and KV `system:auto_encryption_key` (returning `{ retiredD1, retiredKv, verifiedRecords: report.checkedCount, verifiedTables: 17, verifiedPairs: 28 }`).
   - Step 5 (Transient KV Rule): Operators retain `ENCRYPTION_KEY_PREVIOUS` for `>= 15 minutes` post-rotation so in-flight `mfa_pending:${userId}` (`10m` TTL) and `oauth_exchange:${sha256Hex}` (`2m` TTL) KV tickets expire naturally (`B.0.5` §7.2).

---

## 9. Track C — Completeness and Failure Matrix

`[PROPOSED CORRECTION]` All **15 required encryption/retirement tests (`TC-ENC-01`..`TC-ENC-15`)**:

| Test ID | Scenario / Injection | Expected Report & `retireLegacyD1AutoKey()` Outcome |
| :--- | :--- | :--- |
| **`TC-ENC-01`** | **Schema-drift parity test (`0001`–`0039` + `d1-bootstrap.ts`)** | `ENCRYPTED_D1_INVENTORY` matches **17 tables / 28 ciphertext-IV pairs** with 0 missing, 0 extra, exact PK (`id` vs `organization_id`), `key_version`, and `updated_at` flags. |
| **`TC-ENC-02`** | **Full happy-path 17-table / 28-pair rotation & retirement** | All 28 pairs seeded with legacy `v1` ciphertexts rotate to `v2`; `verifyAllEncryptedSecrets(primaryOnly)` returns `verifiedTables.length === 17`, `verifiedPairs === 28`, `deferredActiveClaims === 0`, `ok === true`; `retireLegacyD1AutoKey()` deletes `_wm_system_secrets` & KV key. |
| **`TC-ENC-03`** | **Empty-table & legitimately absent nullable pairs** | Tables with `0` rows classify every declared pair as `'verified_empty_table'`; nullable columns with `(NULL, NULL)` (`refresh_token`, `api_token`, `jwt_prev_secret_encrypted`, etc.) classify as `'verified_absent_nullable'`; `verifiedPairs === 28`, `ok === true`. |
| **`TC-ENC-04`** | **Valid terminal sentinels (`[CONSUMED]`, `[QUARANTINED]`, `[REVOKED]`)** | Valid sentinels paired with `consumed_at` / `quarantined_at` / `status='revoked' && revoked_at` classify as `'verified_terminal_sentinel'`, stale IVs normalize to `''` during rotation (`broker_installations` accepts `'[REVOKED]'` or `''`), `verifiedPairs === 28`. |
| **`TC-ENC-05`** | **Pre-retirement check while 1+ pairs still encrypted with `v1` (`ENCRYPTION_KEY_PREVIOUS`)** | `verifyAllEncryptedSecrets(primaryOnly)` records failure in `failedRecords`, `verifiedPairs < 28`, `ok === false`; `retireLegacyD1AutoKey()` **throws and preserves `_wm_system_secrets` & KV key**. |
| **`TC-ENC-06`** | **SQL / missing-table / schema error on 1 of 17 tables (`listRowsStrict`)** | `tableErrors.length === 1`, affected pair(s) classified as `'not_inspected'` (`inspected: false`), `verifiedTables.length < 17`, `verifiedPairs < 28`, `ok === false`; `retireLegacyD1AutoKey()` **refuses retirement**. |
| **`TC-ENC-07`** | **Half-populated pair `(ct && !iv)` or `(!ct && iv)` on non-sentinel row** | Any of the 28 pairs with one half present and the other empty/NULL classifies as `'failed'`, increments `failedRows`, `verifiedPairs < 28`, `ok === false`; retirement blocked. |
| **`TC-ENC-08`** | **Missing required pair (`!ct && !iv` where `requiredWhenActive === true`)** | Active row on required pair (e.g., `cloudflare_oauth_pending.encrypted_access_token`, `ai_provider_credentials.encrypted_secret`, `application_installation_secrets.encrypted_value`, `oauth_states.code_verifier_encrypted`) with `NULL/''` classifies `'failed'`, `ok === false`. |
| **`TC-ENC-09`** | **Forged / unpaired sentinel (`[QUARANTINED]` without `quarantined_at`, `[CONSUMED]` without `consumed_at`, `[REVOKED]` on `status = 'verified'`)** | Rejects sentinel row in `failedRecords`, classifies pair `'failed'`, `verifiedPairs < 28`, `ok === false`; retirement blocked. |
| **`TC-ENC-10`** | **Active `CLAIMED` pending row (`claim_expires_at > now`) blocks rotation & retirement** | `rotateAllEncryptedSecrets()` skips active `CLAIMED` row (`deferredActiveClaims >= 1`) without overwriting tokens; `verifyAllEncryptedSecrets(..., { checkActiveClaims: true })` classifies pending pair `'deferred_active_claim'`, `verifiedPairs < 28`, `ok === false`; `retireLegacyD1AutoKey()` **refuses retirement** until claim finishes or expires! |
| **`TC-ENC-11`** | **Expired orphan `claim_id` (`claim_expires_at <= now`) is NOT treated as active claim** | Unconsumed row with expired claim lease decrypts/rotates normally (`deferredActiveClaims === 0`); after rotation to `v2`, `verifiedPairs === 28` and retirement succeeds. |
| **`TC-ENC-12`** | **Special case: `cloudflare_turnstile_configs` PK `organization_id`** | Row with `id` absent and PK `organization_id` rotates cleanly (`UPDATE ... WHERE organization_id = ?`) and reports failure `id = row.organization_id` cleanly. |
| **`TC-ENC-13`** | **Special case: `application_installation_secrets` update trigger (`0037:219-232`)** | Rotation updates ONLY `encrypted_value, value_iv, key_version, updated_at WHERE id = ?`, passing `trg_app_install_secrets_validate_update`; re-verification passes `28/28`. |
| **`TC-ENC-14`** | **Special case: `project_git_triggers` shared `key_version` dual-pair atomicity** | Row with legacy `v1` on both `encrypted_webhook_secret` and `encrypted_github_token` rotates BOTH pairs in a single row `UPDATE` under one `key_version` (`0` version skew). |
| **`TC-ENC-15`** | **Special case: Transient KV `mfa_pending` & `oauth_exchange` overlap window** | During `>= 15m` `ENCRYPTION_KEY_PREVIOUS` retention, `v1` KV tickets redeem cleanly while D1 verification reports `17/28` on primary `ENCRYPTION_KEY`; after `15m`, `ENCRYPTION_KEY_PREVIOUS` removal leaves D1 `17/28` intact. |

---

## 10. Track D — Cross-Track Consistency

`[PROPOSED CORRECTION]` Verified alignment across `B.0.4`, `B.0.5`, and this `B.0.6` remediation:

1. **Migration `0039` Schema Additions Align Across All 3 Tracks:**
   - **Step 4 (`cloudflare_oauth_pending_new`) & Step 6 (`broker_oauth_pending`):** Carry `quarantined_at`, `quarantine_reason` (Track B), `claim_id`, `claimed_at`, `claim_expires_at`, `claim_attempts` (Track A lease), AND `commit_manifest_json` (Track A commit integrity).
   - **Step 6 Parent/Junction Extensions:** `cloudflare_oauth_connections`, `cloudflare_accounts`, and `cloudflare_oauth_connection_accounts` receive `last_oauth_claim_id TEXT` + partial indexes (`WHERE last_oauth_claim_id IS NOT NULL`), alongside `oauth_confirm_commit_verifier`.
   - **Step 9 Triggers:** Existing Step 9 triggers (`9.1`–`9.5` from `B.0.2:890-1045`) compose cleanly with Track A triggers `trg_cf_oauth_pending_atomic_consume`, `trg_broker_oauth_pending_atomic_consume`, and `trg_oauth_confirm_commit_verifier_insert` (verified in `:memory:` `node:sqlite`, Cases A, B1, B2, D, plus `inspectMigrationSqlSafety()` `[]`).
2. **Scope Provenance & Quarantine Parity (`B.0.4` Track B + `B.0.6` Track B):**
   - `cloudflare_oauth_pending` sets `scope_grant_status = 'unknown_unconfirmed'`, `scope_response_provenance = 'unknown'`, `scope_confirmed_by_provider = 0`, `needs_user_attention = 1` on `QUARANTINED`.
   - `broker_oauth_pending` sets `scope_grant_status = 'unknown_omitted'` (`0014:77` `CHECK` compliant) on `QUARANTINED`.
   - Pre-claim quarantine (Step 2 / `GET /pending`) NEVER touches active `CLAIMED` rows (`(claim_id IS NULL OR claim_expires_at <= :now)`).
3. **Encryption Rotation / Active Claims / Pending-to-Connection Key Version:**
   - When `/confirm` copies tokens from `cloudflare_oauth_pending` -> `cloudflare_oauth_connections` & `cloudflare_accounts`, `/confirm` either re-encrypts decrypted tokens under the current active primary `ENCRYPTION_KEY` (`targetVersion`) OR `retireLegacyD1AutoKey()` (`deferredActiveClaims === 0 && verifiedPairs === 28`) catches any un-rotated `v1` credential before allowing legacy auto-key deletion. Re-encrypting under the current primary key inside `/confirm` is strongly recommended so in-flight grants always land in `cloudflare_oauth_connections` at the newest `key_version`.
4. **`auth-cleanup.ts` & Step 11 Cutover Gate:**
   - `cleanupExpiredAuthRecords()` deletes `EXPIRED`, `CONSUMED (> 24h)`, and `QUARANTINED (> 7d)` rows cleanly, never deleting live `PENDING` or unexpired `CLAIMED` rows, and never deleting `oauth_reconciliation_issues`.
   - Step 11 cutover validation verifies `verifyAllEncryptedSecrets()` reports **`verifiedTables.length === 17 && verifiedPairs === 28 && deferredActiveClaims === 0 && failedRecords.length === 0 && tableErrors.length === 0 && ok === true`**, zero orphaned `oauth_confirm_commit_verifier` rows (`COUNT(*) = 0`), and `0` non-terminal claims on `consumed_at IS NOT NULL OR quarantined_at IS NOT NULL`.

---

## 11. Remaining Risks and Assumptions

- `[UNVERIFIED ASSUMPTION]` **Cloudflare D1 Remote Trigger Execution Budget:** In `:memory:` `node:sqlite`, multi-statement trigger checks (`json_each` + `COUNT(*)` over manifest JSON) execute in sub-millisecond time. Under remote Cloudflare D1 with `N` selected accounts in a single grant (typically 1–50), trigger query execution remains negligible; however, if an enterprise Cloudflare user authorizes hundreds of accounts in one grant, Step 4/Step 5 bound batching and trigger `json_each` performance should be benchmarked on staging during Phase 1F-B verification (`TC-A-*` + performance smoke check).
- `[UNVERIFIED ASSUMPTION]` **External Cloudflare OAuth / Broker Probe Latency:** Bounding outbound Cloudflare HTTP calls to `12s`/`6s` inside a `30s` claim lease (with single `< 8s` pre-commit extension) assumes normal Cloudflare Worker wall-clock runtime; prolonged multi-account sequential probes (`for` loop vs. bounded concurrency `Promise.all` with `<= 3` concurrency) should respect Cloudflare Worker subrequest limits.
- `[VERIFIED FACT]` **Non-0039 Side-Finding Carried Forward (`B.0.5:326`):** `src/worker/services/sites-apps-service.ts:1684` queries non-existent column `encrypted_secret` instead of `encrypted_secret_key` on `cloudflare_turnstile_configs`; out of Migration `0039` scope, retained for Phase 1F-B / Phase 2 cleanup.
- `[VERIFIED FACT]` **No `.git` Metadata Available:** Cannot inspect prior commits or verify whether un-tracked local branches ever existed.

---

## 12. Exact B.0.5 Clauses Superseded

`PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md` remains preserved unaltered as historical evidence. The following **four** `B.0.5` clauses are **explicitly superseded** by this `B.0.6` audit:

| Superseded `B.0.5` Location | Prior `B.0.5` Clause Summary | Superseding `B.0.6` Specification |
| :--- | :--- | :--- |
| **`B.0.5` §4.4 Step 2 (`:168-171`)** | Unconditional pre-claim quarantine (`WHERE id = ? AND organization_id = ? AND quarantined_at IS NULL AND consumed_at IS NULL`) executed before claim acquisition without excluding active `CLAIMED` leases or wrapping `oauth_reconciliation_issues` in one atomic conditional batch. | **Superseded by `B.0.6` Sections 6.2–6.3 & 7.1:** Option 2 conditional pre-claim quarantine (`WHERE ... AND (claim_id IS NULL OR claim_expires_at <= :nowIso)`) paired with atomic conditional `oauth_reconciliation_issues` + `audit_logs` in one `DB.batch()`, plus post-claim structural re-validation & decrypt quarantine strictly under `claim_id = :claimId`. |
| **`B.0.5` §4.4 Step 5 (`:216-274`) & §5 (`:281-290`)** | Post-batch host JS check (`batchResults[last].meta.changes === 1`) without DB-enforced transaction-level invariants inside `DB.batch()`, leaving `0`-row partial side effects or missing statements able to commit `[CONSUMED]`. | **Superseded by `B.0.6` Sections 4.1–4.3 & 5:** Additive `last_oauth_claim_id`, `commit_manifest_json`, `oauth_confirm_commit_verifier` + triggers `trg_cf_oauth_pending_atomic_consume`, `trg_broker_oauth_pending_atomic_consume`, `trg_oauth_confirm_commit_verifier_insert` enforcing all-or-nothing `RAISE(ABORT)` inside D1 before `COMMIT`. |
| **`B.0.5` §9.2 (`:464-475`) & §11 (`TC-ENC-02`, `:516`)** | `SecretVerificationReport` and `retireLegacyD1AutoKey()` gate checked only `verifiedTables.length === 17 && failedRecords.length === 0 && tableErrors.length === 0`, omitting `verifiedPairs === 28`, 6-state per-pair completeness accounting, and `deferredActiveClaims === 0` block on retirement. | **Superseded by `B.0.6` Sections 8.2 & 9:** Explicit `PairVerificationSummary` completeness equation, `verifiedPairs === 28` requirement across qualifying classifications only, and hard `retireLegacyD1AutoKey()` refusal when `deferredActiveClaims > 0`, tested by `TC-ENC-01`..`TC-ENC-15`. |
| **`B.0.5` §12 & §13 (`:528-556`)** | Final `PASS` verdict and next-step plan issued against un-amended `B.0.5` §4.4 and §9.2. | **Superseded by `B.0.6` Sections 13 & 14:** `PASS` conditioned on unified authority of `B.0.4` + `B.0.5` + `B.0.6` (with `B.0.6` overriding the clauses above). |

---

## 13. Final Verdict

### Authoritative Verdict

**`PASS — READY TO REQUEST PHASE 1F-B IMPLEMENTATION APPROVAL`**

*(Binding Condition: Implementation MUST treat `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md` -> `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md` -> this `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md` as an ordered override chain, where Sections 4–9 of `B.0.6` supersede the four `B.0.5` clauses listed in Section 12.)*

### Verification Against All 10 `PASS` Conditions

1. **DB-enforced all-or-nothing commit integrity in `DB.batch()` (`PASS`):** Track A (Sections 4–5) enforces transaction-internal invariants via `last_oauth_claim_id`, `commit_manifest_json`, `oauth_confirm_commit_verifier`, and `BEFORE UPDATE`/`BEFORE INSERT` triggers verified in `:memory:` `node:sqlite`.
2. **Zero silent `0`-row partial commits or missed statements (`PASS`):** Both `0`-row `0..k-1` side effects (`TC-A-01`..`04`, `TC-A-08`..`10`) and `0`-row/omitted `stmt_k` terminal updates (`TC-A-05`..`06`) trigger `RAISE(ABORT)` and roll back `100%`, while genuine lease loss returns clean `0`-mutation `409 OAUTH_CONFIRM_LEASE_LOST` (`TC-A-07`).
3. **Quarantine cannot override active `CLAIMED` leases (`PASS`):** Track B selects Option 2 with conditional `(claim_id IS NULL OR claim_expires_at <= :nowIso)` pre-claim quarantine and claim-fenced post-claim re-validation/decrypt quarantine (Section 6).
4. **All 7 state transitions formally bounded (`PASS`):** Exact SQL preconditions, side-effects, scrubbing, and contention rules specified for `PENDING -> CLAIMED`, `PENDING -> QUARANTINED`, `CLAIMED -> CONSUMED`, `CLAIMED -> QUARANTINED`, `CLAIMED -> PENDING`, `CLAIMED -> EXPIRED`, and `QUARANTINED -> PURGED` (Section 7.1).
5. **Both `direct` and `broker` flows covered symmetrically (`PASS`):** Identical claim-lease, conditional quarantine, direct-to-broker conversion demotion ordering, `CHECK` compatibility (`unknown_unconfirmed` vs `'unknown_omitted'`), and commit-verifier guarantees across `cloudflare_oauth_pending` and `broker_oauth_pending`.
6. **All 17 tables / 28 pairs & `verifiedPairs === 28` enforced (`PASS`):** Track C defines exact per-pair completeness accounting (`decryptedRows + absentNullableRows + validSentinelRows + deferredActiveClaimRows + failedRows === tableRowCount`) and strict `verifiedPairs === 28` counting (Section 8.2).
7. **`retireLegacyD1AutoKey()` blocks on `deferredActiveClaims > 0` (`PASS`):** Retirement refuses unconditionally unless `ok === true && verifiedTables.length === 17 && verifiedPairs === 28 && deferredActiveClaims === 0 && failedRecords.length === 0 && tableErrors.length === 0` (Section 8.2).
8. **Full failure, race & encryption test matrices defined (`PASS`):** 10 Track A failure-injection tests (`TC-A-01`..`10`), 9 Track B race tests (`TC-B-01`..`09`), and 15 Track C encryption tests (`TC-ENC-01`..`15`) specified deterministically.
9. **Migration safety validator & Step 9 trigger compatibility (`PASS`):** Verified `inspectMigrationSqlSafety()` returns `[]` and new triggers compose cleanly with Step 9.3/9.4 triggers without constraint collisions.
10. **Strict read-only audit boundary preserved (`PASS`):** Zero edits to `src/`, `tests/`, `migrations/0001`–`0038`, or historical reports `B.0`–`B.0.5`; `.git` absence documented explicitly.

---

## 14. Exact Next-Step Recommendation

1. **Request Explicit User Authorization for Phase 1F-B Implementation:** Present `B.0.6` (`PASS`) alongside `B.0.5` and `B.0.4` to obtain explicit Phase 1F-B approval before authoring `migrations/0039_*.sql` or editing `src/`/`tests/`. *(Note: Because `.git` is unavailable in this workspace, create an explicit pre-implementation verification checkpoint/snapshot or verify file checksums before beginning edits.)*
2. **Upon Authorization, Implement in Strict Order:**
   1. Author `migrations/0039_*.sql` combining `B.0.4` §8 + `B.0.5` §4.2 + `B.0.6` §4.1–4.2 (`last_oauth_claim_id`, `commit_manifest_json`, `oauth_confirm_commit_verifier`, and all three atomic-commit triggers), update `src/worker/d1-bootstrap.ts`, and verify `inspectMigrationSqlSafety()` returns `[]`.
   2. Implement `ENCRYPTED_D1_INVENTORY` (17 tables / 28 pairs), `listRowsStrict()`, `PairVerificationSummary` completeness accounting, `verifiedPairs === 28` + `deferredActiveClaims === 0` gates in `src/worker/services/encryption-rotation.ts`, plus `TC-ENC-01`..`15`.
   3. Refactor `accounts.ts`, `broker.ts`, `cloudflare-integrations.ts`, `credentials.ts`, `scope-response.ts`, and `auth-cleanup.ts` to the `B.0.6` Track A & Track B protocol, and execute all `TC-A-*`, `TC-B-*`, `TC-ENC-*`, `TC-CLN-01`, and `TC-MIG-03*` test suites prior to staging migration.
