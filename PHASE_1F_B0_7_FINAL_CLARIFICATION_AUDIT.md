# Phase 1F-B0.7 — Final Clarification Audit
## Migration 0039 Transaction Integrity, Quarantine Lease Safety & Encryption Verification

**Document Status:** Read-Only Final Clarification Audit (`B.0.7`) — **Design & Audit Artifact Only**  
**Authoritative Baseline Preserved:** `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md` (`B.0.6`, preserved untouched)  
**Supporting Design Chain:** `PHASE_1F_B0_3_MIGRATION_0039_FINAL_BLOCKER_AUDIT.md` (`B.0.3`), `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md` (`B.0.4`), `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md` (`B.0.5`), `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md` (`B.0.6`)  
**Execution & Mutation Boundary:** Strictly read-only. Zero application source code, tests, existing migrations (`0001`–`0038`), `d1-bootstrap.ts`, configs, workflows, or prior reports (`B.0`–`B.0.6`) were modified. Migration `0039` was neither created nor executed. All SQL proof checks ran solely in isolated ephemeral `:memory:` SQLite (`node:sqlite` `DatabaseSync`) plus static `inspectMigrationSqlSafety()`. No `.git` repository exists in `/app/applet`.

---

## Legend of Epistemic Tags

- `[VERIFIED FACT]` — Directly observed in existing repository source files, migrations `0001`–`0038`, `B.0.5`–`B.0.6`, isolated `:memory:` `node:sqlite` (`DatabaseSync`) trigger checks, or `inspectMigrationSqlSafety()` during this audit.
- `[PROPOSED CORRECTION]` — Unimplemented SQL, schema, trigger, TypeScript, or test specification defined in `B.0.7` (or `B.0.6` as amended here) required prior to Phase 1F-B implementation sign-off.
- `[UNVERIFIED ASSUMPTION]` — Live Cloudflare D1 runtime/staging characteristics (remote batch latency, concurrent Worker wall-clock jitter) that cannot be measured locally in a read-only design audit.

---

## 1. Executive Summary

`[VERIFIED FACT]` This narrowly scoped clarification audit inspects `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md` (`B.0.6`) against the unmodified repository (`src/`, `tests/`, `migrations/0001`–`0038`, `scripts/migrate-d1.ts`) and resolves all **four** outstanding findings identified during the `B.0.6` review without reopening resolved `B.0.6` architecture:

1. **Track A — Expired Claim Can Still Quarantine a Pending OAuth Record (`B.0.6:572-574, 589`):**
   - `B.0.6` specifies `CLAIMED -> QUARANTINED` (`WHERE id = :pendingId AND organization_id = :orgId AND user_id = :userId AND claim_id = :claimId AND consumed_at IS NULL AND quarantined_at IS NULL`) **without** requiring `claim_expires_at > :qNowIso` and `expires_at > :qNowIso`.
   - If Caller A fails `decryptSecretWithEnv()`, stalls past its 30s lease (`claim_expires_at <= now`), and runs quarantine before Caller B acquires a new lease, Caller A still holds the stale `claim_id` and succeeds in permanently destroying a valid row's ciphertext—or if row `expires_at` has already elapsed, improperly quarantines an `EXPIRED` record.
   - `[PROPOSED CORRECTION]` Mandates database-evaluated lease and lifetime checks (`claim_expires_at > :qNowIso AND expires_at > :qNowIso AND claimed_at IS NOT NULL`) in the `UPDATE` `WHERE` clause across both `cloudflare_oauth_pending` and `broker_oauth_pending`, backed by defense-in-depth `BEFORE UPDATE` triggers (`trg_cf_oauth_pending_quarantine_guard` / `trg_broker_oauth_pending_quarantine_guard`) raising `QUARANTINE_DECRYPT_REQUIRES_LIVE_CLAIM`. Verified in isolated `:memory:` `node:sqlite`.

2. **Track B — Trailing Verifier Misses an Incomplete Audit-Only Batch (`B.0.6:104-110, 338-398`):**
   - `B.0.6`'s `trg_oauth_confirm_commit_verifier_insert` checks `cloudflare_accounts`, `cloudflare_oauth_connections`, `cloudflare_oauth_connection_accounts`, and unconsumed rows still matching `claim_id`, **but omits `audit_logs`**. Under Scenario `B1`, a broken batch that inserts an `audit_logs` row with `0` account/connection/junction rows when `p.claim_id` is `NULL`, replaced, or scrubbed hits `SELECT RAISE(IGNORE)` and silently commits an orphaned `audit_logs` record. Additionally, Scenario `B6-a` revealed that an expired-but-unreplaced claim (`p.claim_expires_at <= NEW.commit_now_iso`) with `0` side-effect mutations incorrectly threw `ATOMIC_COMMIT_TERMINAL_PENDING_TRANSITION_FAILED` instead of exiting via `RAISE(IGNORE)` for `409 OAUTH_CONFIRM_LEASE_LOST`.
   - `[PROPOSED CORRECTION]` Extends `oauth_confirm_commit_verifier` with `audit_log_id TEXT NOT NULL` and `expected_mode TEXT NOT NULL DEFAULT 'consume' CHECK (expected_mode IN ('consume', 'quarantine'))`, adds `ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME` + `expected_mode = 'quarantine'` verifier checks + `AND p.claim_expires_at > NEW.commit_now_iso AND p.expires_at > NEW.commit_now_iso AND p.quarantined_at IS NULL` in `trg_oauth_confirm_commit_verifier_insert`, and adds `trg_audit_logs_oauth_confirm_requires_claim` (`BEFORE INSERT ON audit_logs`) as defense in depth requiring zero persistent schema/table mutations to `audit_logs`. Verified in `:memory:` `node:sqlite` + `inspectMigrationSqlSafety()` (`[]`).

3. **Track C — Test Execution Status Overstated (`B.0.6:34` Test Definitions vs. Actual Execution):**
   - `grep -rnE` across `tests/` and `src/` yields **0 matches** for all 34 tests named in `B.0.6` (`TC-A-01..10`, `TC-B-01..09`, `TC-ENC-01..15`). Those 34 tests are design specifications only: **`Total = 34`**, **`Executed = 0`**, **`PROPOSED_NOT_IMPLEMENTED = 34`**. Isolated `:memory:` `node:sqlite` runs in `B.0.6`/`B.0.7` are prototype trigger proofs only and are reported separately without inflating the 34-test status matrix.

4. **Track D — Encryption Pair-State Classification Count Inconsistency (`B.0.6:33, 622, 760`):**
   - `B.0.6` prose states `"6 pair states"` / `"6-state"` / `"6-Category"` while `PairVerificationClassification` (`B.0.6:629-636`) actually defines **7** members (`4` verified/counted states + `3` blocking/non-verified states). Reconciled cleanly to **7** mutually exclusive classifications across **17 D1 tables**, **28 encrypted pairs**, and **2 transient KV prefixes** (excluded from D1 counts).

- **Track Verdicts:** Track A **CONDITIONAL PASS** | Track B **CONDITIONAL PASS** | Track C **CONDITIONAL PASS** | Track D **PASS** | Track E **CONDITIONAL PASS**.
- **Overall Verdict:** **`CONDITIONAL PASS`** — All design contradictions and edge-case defects identified in `B.0.6` are resolved and SQLite-prototyped cleanly, **but** Migration `0039`, application refactoring, and all 34 acceptance tests remain unimplemented and unexecuted.

---

## 2. Scope and Read-Only Verification

### 2.1 Repository & Git State (`[VERIFIED FACT]`)
- **Git Metadata Availability:** `/app/applet` contains **no `.git` directory** (`ls -la .git` returned `ls: cannot access '.git': No such file or directory`). Commit history, branch lineage, and `git diff` could not be audited (`NOT VERIFIED` via Git). All verification rests on direct filesystem inspection.
- **Unmodified Workspace Baseline:**
  - `migrations/` contains exactly **38** SQL files (`0001_initial.sql` through `0038_cloudflare_oauth_permissions.sql`). No `0039_*.sql` file exists.
  - `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md` (795 lines) and `B.0`–`B.0.5` remain completely untouched.
  - Zero edits were applied to `src/`, `tests/`, `scripts/`, `migrations/`, `package.json`, or any local/remote D1 or KV stores.

### 2.2 Verification Commands Executed During B.0.7 (`[VERIFIED FACT]`)
1. **Static Symbol & Test Discovery (`grep`):**
   - `grep -rnE "TC-A-|TC-B-|TC-ENC-|TC-PND-|quarantined_at|last_oauth_claim_id|oauth_confirm_commit_verifier|commit_manifest_json|PairVerificationClassification|verifiedPairs|deferredActiveClaims" tests/ src/` -> **`NO_MATCHES_FOUND`** (0 matches across all `68` files in `tests/` and all files in `src/`).
2. **Migration Schema Inventory Cross-Check (`grep` on `migrations/`):**
   - Audited all `*_iv` / `encrypted_*` / `*_encrypted` column definitions across `migrations/0001`–`0038`, confirming **17 D1 tables** and **28 ciphertext/IV column pairs** exactly matching `B.0.5` §7.1 (`:337-372`).
3. **Ephemeral `:memory:` SQLite (`node:sqlite` `DatabaseSync`) Trigger & Race Proofs (Two Runs, Exit Code `0`):**
   - **Run 1 (Direct Track A + Track B Scenarios `B1`, `B6-a`):** Verified expired `claimA` quarantine (`[0, 0, 0, 0]`) blocked before Caller B acquires, Caller B acquisition (`1`), stale `claimA` quarantine blocked after Caller B acquires (`[0, 0]`), valid Caller B active quarantine (`[1, 1, 1, 0]`), Scenario `B1` audit-only incomplete batch aborted (`ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME`, `{ orphanAud: null }`), and Scenario `B6-a` expired-untaken stale claim with 0 mutations exiting cleanly via `RAISE(IGNORE)` (`[0, 0, 0] null`).
   - **Run 2 (Broker Track A + Defense-in-Depth Triggers):** Verified broker fenced `UPDATE` (`[0]`), trigger `trg_broker_oauth_pending_quarantine_guard` blocking an unfenced `UPDATE` missing `claim_expires_at` (`QUARANTINE_DECRYPT_REQUIRES_LIVE_CLAIM`), trigger `trg_audit_logs_oauth_confirm_requires_claim` blocking an audit-only batch lacking verifier + live claim (`AUDIT_CONFIRM_NO_ACTIVE_CLAIM`), and verifier blocking an audit-only batch with live claim + verifier (`ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME`, `null`).
4. **Static Migration SQL Safety Validator (`npx tsx`):**
   - Executed `inspectMigrationSqlSafety('0039_b07_test.sql', b07Sql)` on the refined `B.0.7` DDL (`oauth_confirm_commit_verifier` + `trg_cf_oauth_pending_quarantine_guard` + `trg_broker_oauth_pending_quarantine_guard` + `trg_audit_logs_oauth_confirm_requires_claim` + `trg_oauth_confirm_commit_verifier_insert`) -> **`[]`** (`0` violations).

---

## 3. B.0.6 Baseline Preservation

`[VERIFIED FACT]` `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md` remains unaltered historical/baseline evidence and its core architecture is preserved without reopening resolved design choices:

| `B.0.6` Component | Status Under `B.0.7` | Narrow `B.0.7` Clarification / Supersession |
| :--- | :--- | :--- |
| **`B.0.6` §4.1–4.3 (Track A Commit Invariants, `last_oauth_claim_id`, `commit_manifest_json`)** | **Preserved** | Extended only with `audit_log_id`, `expected_mode` (nullable `claim_id`) on `oauth_confirm_commit_verifier` and `trg_oauth_confirm_commit_verifier_insert` audit-only + expired-claim `B6-a` checks (Section 5). |
| **`B.0.6` §6.2–6.3 (Option 2 Conditional Pre-Claim Quarantine + Post-Claim Re-Validation)** | **Preserved** | `CLAIMED -> QUARANTINED` (`B.0.6:572-574` (`Section 6.3` Step 4), `B.0.6:589` (`Section 7.1` row 4)) tightened to require live `claim_expires_at > :qNowIso` and `expires_at > :qNowIso` + `BEFORE UPDATE` quarantine guard triggers (Section 4). |
| **`B.0.6` §7.1 (7-Transition State Model)** | **Preserved** | Row 4 (`CLAIMED -> QUARANTINED`) preconditions amended in Section 4.1–4.2; Rows 1–3 and 5–7 preserved verbatim. |
| **`B.0.6` §8.2 (Encryption Retirement Gate, `PairVerificationSummary`, `verifiedPairs === 28`, `deferredActiveClaims === 0`)** | **Preserved** | `"6 pair states"` prose typo (`B.0.6:33, 622, 760`) corrected to **7** `PairVerificationClassification` states (`4` counted + `3` blocking) in Section 7. |
| **`B.0.6` §§5, 7.2, 9 (34 Test Case Definitions `TC-A-01..10`, `TC-B-01..09`, `TC-ENC-01..15`)** | **Preserved as Specs** | Test execution status clarified accurately (`0/34` implemented/executed; `34` `PROPOSED_NOT_IMPLEMENTED`) in Section 6. |

---

## 4. Track A — Expired Claim Quarantine Safety

### 4.1 Exact Defect in `B.0.6` (`[VERIFIED FACT]`)
- `B.0.6:572-574` (`Section 6.3`, `POST /confirm` Step 4) specifies `CLAIMED -> QUARANTINED` using `WHERE id = :pendingId AND claim_id = :claimId`.
- `B.0.6:589` (`Section 7.1`, Transition #4) specifies `id = :id AND organization_id = :org AND user_id = :userId AND claim_id = :claimId AND consumed_at IS NULL AND quarantined_at IS NULL`.
- **Verified Schema Fact (`migrations/0013_platform_integrations.sql:30-48`, `migrations/0014_central_broker_integration.sql:60-88`):** Neither `cloudflare_oauth_pending` nor `broker_oauth_pending` has a `state` column. Under `0039`, `CLAIMED` is a **computed temporal state**:
  `consumed_at IS NULL AND quarantined_at IS NULL AND claim_id IS NOT NULL AND claim_expires_at > :nowIso AND expires_at > :nowIso`.
- **Race Window Exploit:** If Caller A holds `claim_id = 'claimA'`, fails `decryptSecretWithEnv()` (or fails post-claim validation), and stalls past `claim_expires_at`, the row transitions passively (`CLAIMED -> PENDING`, or `CLAIMED -> EXPIRED` if `expires_at <= :qNowIso`). While `claim_id` still equals `'claimA'` before Caller B acquires `'claimB'`, `B.0.6`'s predicate allows an expired lease holder (`claimA`) to execute `CLAIMED -> QUARANTINED`—destroying a row it no longer leases (or quarantining an already `EXPIRED` row instead of leaving it to `404` + `auth-cleanup`).

### 4.2 Authoritative SQL & Database-Enforced Guard (`[PROPOSED CORRECTION]`)

#### A. Mandatory SQL `WHERE` Predicate (`CLAIMED -> QUARANTINED`, Direct & Broker)
Every `POST /confirm` Step 4 `CLAIMED -> QUARANTINED` batch MUST fence both the pending `UPDATE` and the paired `oauth_reconciliation_issues` / `audit_logs` conditional `INSERT`s on a database-evaluated live lease and live row expiry:

```sql
-- [DESIGN ONLY - NOT EXECUTED]
-- Direct (cloudflare_oauth_pending): uses scope_grant_status = 'unknown_unconfirmed' + provenance fields
-- Broker (broker_oauth_pending): uses scope_grant_status = 'unknown_omitted' (0014:77 CHECK) and omits direct-only provenance columns
UPDATE cloudflare_oauth_pending
   SET quarantined_at = :qNowIso,
       quarantine_reason = :reason,        -- 'PENDING_DECRYPT_FAILED' or 'PENDING_PAYLOAD_INVALID'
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
   AND claim_id = :claimId
   AND claimed_at IS NOT NULL
   AND claim_expires_at IS NOT NULL
   AND claim_expires_at > :qNowIso
   AND consumed_at IS NULL
   AND quarantined_at IS NULL
   AND expires_at > :qNowIso
   AND encrypted_access_token NOT IN ('[CONSUMED]', '[QUARANTINED]', '[REVOKED]');
```

*(For `broker_oauth_pending`, replace the scope assignment with `scope_grant_status = 'unknown_omitted'` and omit `scope_response_provenance`, `scope_confirmed_by_provider`, and `needs_user_attention`, matching `migrations/0014_central_broker_integration.sql:60-88`.)*

#### B. Defense-in-Depth Triggers (`Migration 0039` Step 9)
Even if a future application route omits `claim_expires_at > :qNowIso` from `WHERE`, SQLite rejects `PENDING_DECRYPT_FAILED` quarantine unless an unexpired live claim exists immediately prior to the transition:

```sql
-- [DESIGN ONLY - NOT EXECUTED] Verified in :memory: node:sqlite + inspectMigrationSqlSafety() -> []
CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_pending_quarantine_guard
BEFORE UPDATE ON cloudflare_oauth_pending
WHEN OLD.quarantined_at IS NULL
  AND NEW.quarantined_at IS NOT NULL
  AND NEW.quarantine_reason = 'PENDING_DECRYPT_FAILED'
BEGIN
  SELECT RAISE(ABORT, 'QUARANTINE_DECRYPT_REQUIRES_LIVE_CLAIM')
  WHERE OLD.claim_id IS NULL
     OR OLD.claimed_at IS NULL
     OR OLD.claim_expires_at IS NULL
     OR OLD.claim_expires_at <= NEW.quarantined_at
     OR OLD.expires_at <= NEW.quarantined_at
     OR NEW.claim_id IS NOT NULL;
END;

CREATE TRIGGER IF NOT EXISTS trg_broker_oauth_pending_quarantine_guard
BEFORE UPDATE ON broker_oauth_pending
WHEN OLD.quarantined_at IS NULL
  AND NEW.quarantined_at IS NOT NULL
  AND NEW.quarantine_reason = 'PENDING_DECRYPT_FAILED'
BEGIN
  SELECT RAISE(ABORT, 'QUARANTINE_DECRYPT_REQUIRES_LIVE_CLAIM')
  WHERE OLD.claim_id IS NULL
     OR OLD.claimed_at IS NULL
     OR OLD.claim_expires_at IS NULL
     OR OLD.claim_expires_at <= NEW.quarantined_at
     OR OLD.expires_at <= NEW.quarantined_at
     OR NEW.claim_id IS NOT NULL;
END;
```

*(Note why the trigger scopes `quarantine_reason = 'PENDING_DECRYPT_FAILED'`: pre-claim `PENDING -> QUARANTINED` for malformed JSON via `GET /pending` or Step 2 may legitimately run when `OLD.claim_id IS NULL` OR `OLD.claim_expires_at <= NEW.quarantined_at`! By contrast, `PENDING_DECRYPT_FAILED` ONLY occurs inside `POST /confirm` Step 4 under an active lease, so `trg_*_quarantine_guard` can unconditionally reject expired/null leases without breaking pre-claim structural quarantine.)*

- **Post-Batch Resolution Rule (`POST /confirm` Step 4 Quarantine):**
  - If `quarantineBatchResults[0].meta.changes === 1`: tokens were scrubbed and secret-free `oauth_reconciliation_issues` + `audit_logs` committed atomically -> return `422 PENDING_OAUTH_DECRYPT_FAILED` (or `422 PENDING_OAUTH_PAYLOAD_INVALID`).
  - If `changes === 0` (or trigger throws `QUARANTINE_DECRYPT_REQUIRES_LIVE_CLAIM`): re-read status -> if `quarantined_at IS NOT NULL`, return `409 PENDING_OAUTH_QUARANTINED`; if `consumed_at IS NOT NULL` or active/replaced `claim_id !== :claimId` or expired lease, return `409 OAUTH_CONFIRM_LEASE_LOST` (`404` if `expires_at <= :qNowIso`); **0 issues written**.

### 4.3 Evaluation of All 8 Required Cases (Direct + Broker)

| Case # | Scenario Evaluated (`direct` & `broker`) | `B.0.6` Behavior | `B.0.7` SQL `WHERE` + Trigger Behavior & HTTP Result | Evidence Classification |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Expired claim (`claimA`) attempts quarantine before Caller B acquires new lease** | **VULNERABLE (`[VERIFIED FACT]`):** `WHERE claim_id = 'claimA'` matches `1` row and destroys it while `claim_expires_at <= :qNowIso`. | **BLOCKED:** `AND claim_expires_at > :qNowIso` yields `changes = 0` (`[0,0,0,0]`); `trg_*_quarantine_guard` also aborts (`QUARANTINE_DECRYPT_REQUIRES_LIVE_CLAIM`) if `WHERE` omitted. Caller A returns `409 OAUTH_CONFIRM_LEASE_LOST`; `0` issues written. | **Executed SQLite Proof** (`B.0.7` Run 1 direct `[0,0,0,0]`, Run 2 broker `[0]` + trigger abort). Full route Vitest (`TC-B-05`) **`PROPOSED_NOT_IMPLEMENTED`**. |
| **2** | **Caller B acquires new lease (`claimB`) after `claimA` expired** | **PASS:** `(claim_id IS NULL OR claim_expires_at <= :now)` allows `PENDING -> CLAIMED`. | **PASS:** Caller B CAS updates `claim_id = 'claimB', claim_expires_at = :bExp, claim_attempts = claim_attempts + 1` (`changes = 1`). | **Executed SQLite Proof** (`B.0.7` Run 1: Caller B acquires `1`). Route Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **3** | **Stale `claimA` attempts quarantine after Caller B acquired `claimB`** | **PASS:** `WHERE claim_id = 'claimA'` misses (`claim_id = 'claimB'`). | **PASS:** `WHERE claim_id = 'claimA' AND claim_expires_at > :qNowIso` yields `0` (`[0,0]`); `claimB` lease and tokens stay untouched; `0` issues written. | **Executed SQLite Proof** (`B.0.7` Run 1: `[0, 0]`). Route Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **4** | **Stale `claimA` triggers `PENDING_DECRYPT_FAILED` via buggy/unfenced caller while `claimB` runs** | **UNPROTECTED** if SQL `WHERE` accidentally omitted `claim_id = :claimId` and `claim_expires_at > :qNowIso` before `0039`. | **PROTECTED IF unfenced on expired `claimA`:** Trigger rejects unless `OLD` had live claim AND `NEW.claim_id IS NULL`; if fenced on `claim_id = :claimA`, `0` rows match (`claimB` unaffected). *(Note: to prevent a buggy caller from forging `WHERE id = :id` with no `claim_id` check while `claimB` is active, application batch also uses `expected_mode = 'quarantine'` verifier + `claim_id` check.)* | **Executed SQLite Proof** (`B.0.7` Run 2 trigger check). Full route test **`PROPOSED_NOT_IMPLEMENTED`**. |
| **5** | **Valid active claim holder (`claimB`) hits decrypt failure and quarantines within lease** | **PASS:** Scrubs row + writes `oauth_reconciliation_issues` + `audit_logs`. | **PASS:** `claim_id = 'claimB' AND claim_expires_at > :qNowIso AND expires_at > :qNowIso` matches `1` row; `trg_*_quarantine_guard` passes; issue + audit log commit (`[1, 1, 1, 0]` with `expected_mode = 'quarantine'` verifier); returns `422 PENDING_OAUTH_DECRYPT_FAILED`. | **Executed SQLite Proof** (`B.0.7` Run 1: `[1, 1, 1, 0]`). Route Vitest (`TC-B-04`) **`PROPOSED_NOT_IMPLEMENTED`**. |
| **6** | **Already `EXPIRED` row (`expires_at <= :qNowIso`) with orphaned crash `claim_id`** | **VULNERABLE:** `B.0.6:589` omitted `expires_at > :qNowIso`, letting an active-looking `claim_id` quarantine an expired row. | **BLOCKED:** `AND expires_at > :qNowIso` returns `0` rows; `trg_*_quarantine_guard` also enforces `OLD.expires_at > NEW.quarantined_at`; route returns `404 PENDING_OAUTH_EXPIRED` with `0` issues, leaving purge to `auth-cleanup`. | **Design + SQL Predicate Verified** against `0013:45`, `0014:85`. Route/cleanup Vitest (`TC-B-07`) **`PROPOSED_NOT_IMPLEMENTED`**. |
| **7** | **Direct vs. Broker column & `CHECK` constraint parity on quarantine** | **PASS:** Direct uses `'unknown_unconfirmed'` + provenance cols; Broker uses `'unknown_omitted'`. | **PASS:** Verified against `migrations/0014_central_broker_integration.sql:77` (`CHECK (scope_grant_status IN ('full', 'partial', 'unknown_omitted'))`) and `0038` direct schema; trigger `trg_broker_oauth_pending_quarantine_guard` executes identically. | **Verified Schema + Executed SQLite Proof** (Run 2 broker trigger). Route Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **8** | **Pre-claim (`PENDING -> QUARANTINED`) vs. Post-claim (`CLAIMED -> QUARANTINED`) separation** | **PASS** for pre-claim `(claim_id IS NULL OR claim_expires_at <= :now)`. | **PASS:** Pre-claim malformed JSON (`PENDING_PAYLOAD_INVALID`) quarantines unclaimed or expired-claim rows safely without clobbering active claims; post-claim `PENDING_DECRYPT_FAILED` exclusively requires live `claim_id` + `claim_expires_at > :qNowIso`. | **Verified Design Reconciliation** (`B.0.6` §6.3 + `B.0.7` §4.2). Pre-0039 legacy tests do not test `quarantined_at` (`0` matches in `tests/`). |

---

## 5. Track B — Audit-Only Batch and Trailing Verifier Integrity

### 5.1 Exact Defect in `B.0.6` (`[VERIFIED FACT]`)
1. **Scenario `B1` (Audit-Only Partial Batch Escapes `trg_oauth_confirm_commit_verifier_insert`):**
   - `B.0.6:338-398` inspects `cloudflare_accounts` (`ca.last_oauth_claim_id = NEW.claim_id`), `cloudflare_oauth_connections` (`c.last_oauth_claim_id = NEW.claim_id`), `cloudflare_oauth_connection_accounts` (`j.last_oauth_claim_id = NEW.claim_id`), and `p.claim_id = NEW.claim_id AND p.consumed_at IS NULL`.
   - `audit_logs` (`migrations/0001_initial.sql:338-351`) has **no `last_oauth_claim_id` column** and `oauth_confirm_commit_verifier` (`B.0.6:104-110`) has **no `audit_log_id` column**.
   - Therefore, if a buggy or interrupted batch executes ONLY `INSERT INTO audit_logs (...)` (leaving `0` mutations in accounts/connections/links) while `pending.claim_id` is `NULL`, overwritten by Caller B, or already consumed, every `EXISTS` guard in `B.0.6:341-394` evaluates `FALSE`, the trigger reaches `SELECT RAISE(IGNORE);` (`B.0.6:397`), and `DB.batch()` **silently commits an orphaned `audit_logs` row**!
2. **Scenario `B6-a` Subtlety (Expired Unreplaced Claim vs. Stolen Claim):**
   - Under `B.0.6:379-394`, `ATOMIC_COMMIT_TERMINAL_PENDING_TRANSITION_FAILED` fires whenever `p.claim_id = NEW.claim_id AND p.consumed_at IS NULL`.
   - If Caller A stalled past 30s (`p.claim_expires_at <= NEW.commit_now_iso`) and **no** Caller B overwrote `p.claim_id` yet, then `<claimFence>` on statements `0..k` causes **0 mutations** across every statement (`consumeChanges = 0`). Because `p.claim_id` still equals `NEW.claim_id`, `B.0.6:385/392` throws `500 ATOMIC_COMMIT_TERMINAL_PENDING_TRANSITION_FAILED` instead of exiting cleanly via `RAISE(IGNORE)` for **`409 OAUTH_CONFIRM_LEASE_LOST`**!

### 5.2 Smallest Database-Enforced Corrections (`[PROPOSED CORRECTION]`)

Zero existing columns or rows in `audit_logs` are altered. Only `oauth_confirm_commit_verifier` (a permanently 0-row sentinel table) and triggers are refined:

```sql
-- ============================================================================
-- [DESIGN ONLY - NOT EXECUTED]
-- Refined 0039 Verifier Table + Trailing Verifier + Audit Defense-in-Depth Triggers
-- Verified in :memory: node:sqlite (DatabaseSync) + inspectMigrationSqlSafety() -> []
-- ============================================================================

-- 1) Refined permanently-empty verifier table (adds audit_log_id + expected_mode; claim_id nullable for quarantine)
CREATE TABLE IF NOT EXISTS oauth_confirm_commit_verifier (
  pending_table TEXT NOT NULL CHECK (pending_table IN ('cloudflare_oauth_pending', 'broker_oauth_pending')),
  pending_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  claim_id TEXT,
  audit_log_id TEXT NOT NULL,
  expected_mode TEXT NOT NULL DEFAULT 'consume' CHECK (expected_mode IN ('consume', 'quarantine')),
  commit_now_iso TEXT NOT NULL
);

-- 2) Defense-in-depth BEFORE INSERT guard on audit_logs for confirm-success audit rows
--    Safe for selectAccounts=0: accounts.ts:1973 uses action = 'account.connect_oauth' (NOT '_confirm');
--    broker selectAccounts=0 does NOT use 'account.broker_oauth_confirm' (broker.ts:1865 is /confirm only).
CREATE TRIGGER IF NOT EXISTS trg_audit_logs_oauth_confirm_requires_claim
BEFORE INSERT ON audit_logs
WHEN NEW.status = 'success'
  AND NEW.action IN ('account.connect_oauth_confirm', 'account.broker_oauth_confirm')
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_CONFIRM_NO_ACTIVE_CLAIM')
  WHERE (
    NEW.action = 'account.connect_oauth_confirm'
    AND NOT EXISTS (
      SELECT 1 FROM cloudflare_oauth_pending p
      WHERE p.organization_id = NEW.organization_id
        AND p.claim_id IS NOT NULL
        AND p.claimed_at IS NOT NULL
        AND p.claim_expires_at > NEW.created_at
        AND p.expires_at > NEW.created_at
        AND p.consumed_at IS NULL
        AND p.quarantined_at IS NULL
    )
  ) OR (
    NEW.action = 'account.broker_oauth_confirm'
    AND NOT EXISTS (
      SELECT 1 FROM broker_oauth_pending p
      WHERE p.organization_id = NEW.organization_id
        AND p.claim_id IS NOT NULL
        AND p.claimed_at IS NOT NULL
        AND p.claim_expires_at > NEW.created_at
        AND p.expires_at > NEW.created_at
        AND p.consumed_at IS NULL
        AND p.quarantined_at IS NULL
    )
  );
END;

-- 3) Refined Trailing Zero-Row Verifier Trigger (handles 'consume', 'quarantine', B1 audit-only, and B6-a expired lease)
CREATE TRIGGER IF NOT EXISTS trg_oauth_confirm_commit_verifier_insert
BEFORE INSERT ON oauth_confirm_commit_verifier
BEGIN
  -- Consume-mode partial side-effect checks (require claim_id non-null)
  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_ACCOUNT_WITHOUT_CONSUME')
  WHERE NEW.expected_mode = 'consume'
    AND NEW.claim_id IS NOT NULL
    AND EXISTS (
      SELECT 1 FROM cloudflare_accounts ca
      WHERE ca.organization_id = NEW.organization_id AND ca.last_oauth_claim_id = NEW.claim_id
    )
    AND NOT EXISTS (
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
  WHERE NEW.expected_mode = 'consume'
    AND NEW.claim_id IS NOT NULL
    AND EXISTS (
      SELECT 1 FROM cloudflare_oauth_connections c
      WHERE c.organization_id = NEW.organization_id AND c.last_oauth_claim_id = NEW.claim_id
    )
    AND NOT EXISTS (
      SELECT 1 FROM cloudflare_oauth_pending p
      WHERE NEW.pending_table = 'cloudflare_oauth_pending'
        AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
        AND p.consumed_at = NEW.commit_now_iso AND p.quarantined_at IS NULL
    );

  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_LINK_WITHOUT_CONSUME')
  WHERE NEW.expected_mode = 'consume'
    AND NEW.claim_id IS NOT NULL
    AND EXISTS (
      SELECT 1 FROM cloudflare_oauth_connection_accounts j
      WHERE j.organization_id = NEW.organization_id AND j.last_oauth_claim_id = NEW.claim_id
    )
    AND NOT EXISTS (
      SELECT 1 FROM cloudflare_oauth_pending p
      WHERE NEW.pending_table = 'cloudflare_oauth_pending'
        AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
        AND p.consumed_at = NEW.commit_now_iso AND p.quarantined_at IS NULL
    );

  -- [NEW IN B.0.7] Scenario B1 closure: orphan audit_logs row without terminal [CONSUMED] matching $.auditLogId
  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME')
  WHERE NEW.expected_mode = 'consume'
    AND EXISTS (
      SELECT 1 FROM audit_logs a
      WHERE a.id = NEW.audit_log_id
        AND a.organization_id = NEW.organization_id
        AND a.created_at = NEW.commit_now_iso
    )
    AND NOT EXISTS (
      SELECT 1 FROM cloudflare_oauth_pending p
      WHERE NEW.pending_table = 'cloudflare_oauth_pending'
        AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
        AND p.consumed_at = NEW.commit_now_iso AND p.quarantined_at IS NULL
        AND p.encrypted_access_token = '[CONSUMED]'
        AND json_extract(p.commit_manifest_json, '$.auditLogId') = NEW.audit_log_id
      UNION ALL
      SELECT 1 FROM broker_oauth_pending p
      WHERE NEW.pending_table = 'broker_oauth_pending'
        AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
        AND p.consumed_at = NEW.commit_now_iso AND p.quarantined_at IS NULL
        AND p.encrypted_access_token = '[CONSUMED]'
        AND json_extract(p.commit_manifest_json, '$.auditLogId') = NEW.audit_log_id
    );

  -- [AMENDED IN B.0.7] Scenario B6-a fix: only abort if lease was STILL live & unexpired at commit_now_iso
  SELECT RAISE(ABORT, 'ATOMIC_COMMIT_TERMINAL_PENDING_TRANSITION_FAILED')
  WHERE NEW.expected_mode = 'consume'
    AND NEW.claim_id IS NOT NULL
    AND (
      (
        NEW.pending_table = 'cloudflare_oauth_pending'
        AND EXISTS (
          SELECT 1 FROM cloudflare_oauth_pending p
          WHERE p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
            AND p.claim_id = NEW.claim_id
            AND p.claim_expires_at > NEW.commit_now_iso
            AND p.expires_at > NEW.commit_now_iso
            AND p.consumed_at IS NULL AND p.quarantined_at IS NULL
        )
      ) OR (
        NEW.pending_table = 'broker_oauth_pending'
        AND EXISTS (
          SELECT 1 FROM broker_oauth_pending p
          WHERE p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
            AND p.claim_id = NEW.claim_id
            AND p.claim_expires_at > NEW.commit_now_iso
            AND p.expires_at > NEW.commit_now_iso
            AND p.consumed_at IS NULL AND p.quarantined_at IS NULL
        )
      )
    );

  -- [NEW IN B.0.7] Quarantine-mode batch completeness check (pre-claim or claim-held quarantine)
  SELECT RAISE(ABORT, 'ATOMIC_QUARANTINE_PARTIAL_WRITE_WITHOUT_TERMINAL')
  WHERE NEW.expected_mode = 'quarantine'
    AND (
      EXISTS (
        SELECT 1 FROM audit_logs a
        WHERE a.id = NEW.audit_log_id AND a.organization_id = NEW.organization_id AND a.created_at = NEW.commit_now_iso
      ) OR EXISTS (
        SELECT 1 FROM oauth_reconciliation_issues ori
        WHERE ori.organization_id = NEW.organization_id AND ori.source_table = NEW.pending_table
          AND ori.source_id = NEW.pending_id AND ori.created_at = NEW.commit_now_iso
      )
    )
    AND NOT EXISTS (
      SELECT 1 FROM cloudflare_oauth_pending p
      WHERE NEW.pending_table = 'cloudflare_oauth_pending'
        AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
        AND p.quarantined_at = NEW.commit_now_iso AND p.consumed_at = NEW.commit_now_iso
        AND p.encrypted_access_token = '[QUARANTINED]'
      UNION ALL
      SELECT 1 FROM broker_oauth_pending p
      WHERE NEW.pending_table = 'broker_oauth_pending'
        AND p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
        AND p.quarantined_at = NEW.commit_now_iso AND p.consumed_at = NEW.commit_now_iso
        AND p.encrypted_access_token = '[QUARANTINED]'
    );

  SELECT RAISE(ABORT, 'ATOMIC_QUARANTINE_TERMINAL_TRANSITION_FAILED')
  WHERE NEW.expected_mode = 'quarantine'
    AND NEW.claim_id IS NOT NULL
    AND (
      (
        NEW.pending_table = 'cloudflare_oauth_pending'
        AND EXISTS (
          SELECT 1 FROM cloudflare_oauth_pending p
          WHERE p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
            AND p.claim_id = NEW.claim_id AND p.claim_expires_at > NEW.commit_now_iso
            AND p.expires_at > NEW.commit_now_iso AND p.consumed_at IS NULL AND p.quarantined_at IS NULL
        )
      ) OR (
        NEW.pending_table = 'broker_oauth_pending'
        AND EXISTS (
          SELECT 1 FROM broker_oauth_pending p
          WHERE p.id = NEW.pending_id AND p.organization_id = NEW.organization_id
            AND p.claim_id = NEW.claim_id AND p.claim_expires_at > NEW.commit_now_iso
            AND p.expires_at > NEW.commit_now_iso AND p.consumed_at IS NULL AND p.quarantined_at IS NULL
        )
      )
    );

  SELECT RAISE(IGNORE);
END;
```

**Architecture Constraint (`[VERIFIED FACT]` — SQLite Trigger Boundary):** SQLite/D1 triggers only fire on executed DML statements. If an engineer constructs a broken transaction that omits **both** `oauth_confirm_commit_verifier` **and** the terminal pending `UPDATE` (and uses a non-confirm `audit_logs.action`), no SQL trigger fires on the omitted statement. Therefore, **mandatory shared helper constructors** (`buildDirectConfirmBatch()`, `buildBrokerConfirmBatch()`, `buildPendingQuarantineBatch()`) enforced by unit/integration tests remain a required implementation control alongside the triggers above.

### 5.3 Scenario-by-Scenario Evaluation (`B1`–`B6`) Across All 5 Required Points

| Scenario | 1. Rows Present / Attempted Before Verifier | 2. `B.0.6` Trigger vs. `B.0.7` Trigger | 3. Orphan `audit_logs` / Partial State Possible? | 4. Exact DB Error & HTTP Status | 5. Why `B.0.7` Fix + Builder Helper Closes It |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`B1` (Audit-Only Batch, Stale/Null/Replaced `claim_id`)** | `0` accounts, `0` connections, `0` links; `1` `audit_logs` row inserted (`a.id = auditLogId`), `stmt_k` omitted or `0` changes (`claim_id` is `NULL`/stolen). | **`B.0.6` MISSES:** No accounts/conns/links exist and `p.claim_id != NEW.claim_id` -> `RAISE(IGNORE)`.<br>**`B.0.7` CATCHES BOTH WAYS:** If `stmt_{k+1}` runs -> `ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME`. Even if `stmt_{k+1}` was omitted -> `trg_audit_logs_oauth_confirm_requires_claim` catches confirm-success audit insert (`AUDIT_CONFIRM_NO_ACTIVE_CLAIM`). | **No** (verified in `:memory:` `node:sqlite`: `{ orphanAud: null }`). Only escaped if a caller bypassed BOTH the shared builder (omitting `stmt_{k+1}`) AND used a non-confirm audit action. | `ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME` (or `AUDIT_CONFIRM_NO_ACTIVE_CLAIM`) -> full `ROLLBACK` -> `500`. | Verifier matches `NEW.audit_log_id` explicitly against `json_extract(p.commit_manifest_json, '$.auditLogId')` + `[CONSUMED]`; shared batch builder always includes `stmt_{k+1}`. |
| **`B2` (Side Effects Mutated + `audit_logs` Inserted + `stmt_k` Omitted / `0` Changes)** | Account/connection/link mutated with `last_oauth_claim_id = :claimId` + `audit_logs` inserted; pending still unconsumed. | Both `B.0.6` and `B.0.7` raise `ATOMIC_COMMIT_PARTIAL_ACCOUNT/CONN/LINK_WITHOUT_CONSUME` (or `TERMINAL_PENDING_TRANSITION_FAILED` if `0` partial rows on live claim). `B.0.7` also rejects `audit_logs` alone. | **No** — 100% transaction rollback. | `ATOMIC_COMMIT_PARTIAL_*_WITHOUT_CONSUME` -> `500`. | Every mutated parent/junction carries `last_oauth_claim_id` AND verifier binds `audit_log_id`, ensuring any partial mutation aborts before `COMMIT`. |
| **`B3` (`stmt_k` Consumes Pending, Side Effects / `audit_logs` `0` Rows)** | `stmt_k` runs `BEFORE UPDATE` (`trg_*_oauth_pending_atomic_consume`) with `commit_manifest_json`; `audit_logs`, `connection`, `account`, or `link` missing/`0` rows. | Identical in `B.0.6` and `B.0.7`: `trg_*_oauth_pending_atomic_consume` aborts immediately inside `stmt_k` before `stmt_{k+1}` is even reached. | **No** (`[CONSUMED]` cannot commit unless 100% of manifest invariants exist). | `ATOMIC_COMMIT_AUDIT_MISSING` / `CONNECTION_MISSING` / `ACCOUNT_*` / `LINK_*` -> `500`. | `trg_*_oauth_pending_atomic_consume` checks manifest element-by-element + `COUNT(*)` + `audit_logs.created_at = NEW.consumed_at` inside D1. |
| **`B4` (`audit_logs` Succeeds + `oauth_confirm_commit_verifier` Succeeds Alongside Valid Consume)** | Full valid batch: accounts, connection, links, `audit_logs`, `stmt_k` `[CONSUMED]` with matching `commit_manifest_json.auditLogId`, `stmt_{k+1}` verifier. | `trg_*_oauth_pending_atomic_consume` passes; `trg_audit_logs_oauth_confirm_requires_claim` sees live claim (still held until `stmt_k`); `trg_oauth_confirm_commit_verifier_insert` sees `consumed_at = commit_now_iso` & matching `auditLogId` -> exits cleanly via `RAISE(IGNORE)` (`0` rows stored in verifier). | **No** — complete valid commit, `0` rows in `oauth_confirm_commit_verifier`. | Clean commit (`consumeChanges === 1`) -> HTTP **`201`**. | `audit_logs` (`stmt_{k-1}`) runs *before* `stmt_k` (`[CONSUMED]`) so `trg_audit_logs_oauth_confirm_requires_claim` sees live claim cleanly; verifier (`stmt_{k+1}`) runs *after* `stmt_k` and sees `[CONSUMED]` + `auditLogId`. |
| **`B5` (Quarantine Batch: Partial `oauth_reconciliation_issues` or `audit_logs` Without Terminal `[QUARANTINED]`)** | E.g., `audit_logs` or `oauth_reconciliation_issues` inserted without `[QUARANTINED]` terminal row, OR active-claim `CLAIMED -> QUARANTINED` where terminal `UPDATE` failed. | **`B.0.6` UNCOVERED** by verifier.<br>**`B.0.7` ENFORCED** via `expected_mode = 'quarantine'` in `oauth_confirm_commit_verifier`: aborts on orphan issue/audit (`ATOMIC_QUARANTINE_PARTIAL_WRITE_WITHOUT_TERMINAL`) or failed live-claim quarantine (`ATOMIC_QUARANTINE_TERMINAL_TRANSITION_FAILED`), while leaving lost-lease `0`-mutation quarantine cleanly to `RAISE(IGNORE)`. | **No** (both pre-claim and claim-held quarantine batches verified atomically). | Clean quarantine -> `422`; lost lease (`0` writes) -> `409`; partial corruption -> `500` rollback. | Adds trailing `expected_mode = 'quarantine'` verifier statement at zero persistent table cost (`oauth_confirm_commit_verifier` remains empty). |
| **`B6` (Genuine Lease Loss — Both Sub-Cases `B6-a` & `B6-b`)** | **`B6-a` (Expired Untaken Lease):** `p.claim_id = :claimId` still on row, `p.claim_expires_at <= :commitNowIso`; `<claimFence>` yields `0` changes on all statements `0..k`.<br>**`B6-b` (Stolen Lease):** `p.claim_id = 'claimB'` (`!= 'claimA'`); `<claimFence>` yields `0` changes on `0..k`. | **`B.0.6` BUG ON `B6-a`:** `B.0.6:385,392` checked only `p.claim_id = NEW.claim_id AND p.consumed_at IS NULL` -> falsely threw `500 ATOMIC_COMMIT_TERMINAL_PENDING_TRANSITION_FAILED` on `B6-a`!<br>**`B.0.7` FIXED FOR BOTH:** `B.0.7` requires `p.claim_expires_at > NEW.commit_now_iso AND p.expires_at > NEW.commit_now_iso`, so `B6-a` and `B6-b` both take `SELECT RAISE(IGNORE);` with `0` mutations! | **No** — `0` rows mutated anywhere; `trg_audit_logs_oauth_confirm_requires_claim` not triggered (`SELECT ... WHERE <claimFence>` yields `0` audit rows). | Zero SQLite error; `batchResults` all `changes = 0` -> HTTP **`409 OAUTH_CONFIRM_LEASE_LOST`** (or `404` if expired). | Verified in `:memory:` `node:sqlite` Run 1 (`[0, 0, 0] null`): distinguishes clean expired/stolen lease loss (`409`) from live-lease silent failure (`500`). |

---

## 6. Track C — Test Execution Evidence Matrix

### 6.1 Epistemic Audit Finding (`[VERIFIED FACT]`)
- `B.0.6` defined **34** test IDs across Track A (`TC-A-01..10`), Track B (`TC-B-01..09`), and Track C (`TC-ENC-01..15`), and annotated 6 Track A tests and 1 Track B test with `*(Verified in :memory: node:sqlite)*`.
- **Correction of Overstated Execution Status:** Searching the entire repository (`tests/` = 68 files, `src/`) returns **0 occurrences** of `TC-A-*`, `TC-B-*`, `TC-ENC-*`, `last_oauth_claim_id`, `oauth_confirm_commit_verifier`, `quarantined_at`, `PairVerificationClassification`, `verifiedPairs`, or `deferredActiveClaims`. None of the 34 test cases exist in Vitest test files, and Migration `0039` + TypeScript implementation do not exist yet. Isolated `:memory:` `node:sqlite` SQLite scripts verified **SQL/trigger prototype behavior only**, **not** implemented application routes or Vitest suites.

### 6.2 Mandatory 6-Status Matrix for All 34 Tests Defined in `B.0.6`

Allowed statuses: `EXECUTED_PASS` | `EXECUTED_FAIL` | `SOURCE_EXISTS_NOT_EXECUTED` | `PROPOSED_NOT_IMPLEMENTED` | `BLOCKED` | `NOT_APPLICABLE`.

#### Track A Tests (`10` Tests: `TC-A-01`–`TC-A-10`)
| Test ID | `B.0.6` Description Summary | Classification Status | Repository / Prototype Basis |
| :--- | :--- | :--- | :--- |
| `TC-A-01` | Direct `cloudflare_accounts` `UPDATE` matches `0` rows -> rollback via `ATOMIC_COMMIT_ACCOUNT_COUNT_MISMATCH` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQL/trigger prototype only in `:memory:` `node:sqlite` (`B.0.6`). |
| `TC-A-02` | Direct `cloudflare_oauth_connections` `UPDATE` matches `0` rows -> rollback via `ATOMIC_COMMIT_CONNECTION_MISSING` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/` or `src/`. |
| `TC-A-03` | Direct Step 3 demote + Step 5 missing link promotion -> rollback via `ATOMIC_COMMIT_LINK_INVARIANT_FAILED` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQL/trigger prototype only (`B.0.6` Case A). |
| `TC-A-04` | Direct `audit_logs` missing/`0` rows -> rollback via `ATOMIC_COMMIT_AUDIT_MISSING` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; `B.0.7` extends audit check into `trg_oauth_confirm_commit_verifier_insert`. |
| `TC-A-05` | `stmt_k` terminal pending `UPDATE` `0` rows after connection mutated -> rollback via verifier | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQL/trigger prototype only (`B.0.6`). |
| `TC-A-06` | Incomplete `DB.batch()` omitting link/audit/consume (incl. `B.0.7` Scenario `B1` audit-only) | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQL/trigger prototype (`B.0.6` Case D + `B.0.7` Run 1/Run 2 `B1`). |
| `TC-A-07` | Direct & Broker stale/stolen/expired (`B6-a`/`B6-b`) lease -> `0`-mutation `RAISE(IGNORE)` + `409` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQL/trigger prototype (`B.0.6` + `B.0.7` Run 1 `B6-a`). |
| `TC-A-08` | Broker multi-account `0`-row partial `UPDATE` -> full rollback | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQL/trigger prototype (`B.0.6` Case B2). |
| `TC-A-09` | Broker direct->broker conversion (valid `201` + Step 2 `0`-row rollback) | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQL/trigger prototype (`B.0.6` Case B1). |
| `TC-A-10` | Broker installation revoked mid-probe -> `0` writes + `ATOMIC_COMMIT_INSTALLATION_INVALID` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/` or `src/`. |

#### Track B Tests (`9` Tests: `TC-B-01`–`TC-B-09`)
| Test ID | `B.0.6` Description Summary | Classification Status | Repository / Prototype Basis |
| :--- | :--- | :--- | :--- |
| `TC-B-01` | Malformed `GET /pending` vs. active `CLAIMED` `POST /confirm` -> `0` issues, `409 OAUTH_CONFIRM_IN_PROGRESS` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQL/trigger prototype (`B.0.6` Case C). |
| `TC-B-02` | Concurrent `GET /pending` + `POST /confirm` race on unclaimed malformed `PENDING` -> `1` issue, loser `409` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/` or `src/`. |
| `TC-B-03` | Pre-claim quarantine followed by stale `POST /confirm` -> `409 PENDING_OAUTH_QUARANTINED` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/` or `src/`. |
| `TC-B-04` | Valid `CLAIMED` `POST /confirm` hits decrypt failure while `GET /pending` polls -> `CLAIMED -> QUARANTINED` (`422`) | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; `B.0.7` Run 1 `[1,1,1,0]` SQLite proof only. |
| `TC-B-05` | Stalled decrypt-failure `claimA` expired before/after `claimB` -> blocked by live-lease `WHERE` + trigger (`B.0.7` Cases 1–4) | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; `B.0.7` Run 1 & Run 2 SQLite trigger proofs only. |
| `TC-B-06` | Recoverable `409` (`CLOUDFLARE_ACCOUNT_MISMATCH` / downgrade) releases `CLAIMED -> PENDING` for retry | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/` (`cbiv-broker-hardening.test.ts:1290` & `cloudflare-oauth-permissions.test.ts:3337` pre-0039 only). |
| `TC-B-07` | Expired row with corrupted `accounts_json`/crash `claim_id` -> `404 PENDING_OAUTH_EXPIRED`, never quarantined | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/` or `src/`. |
| `TC-B-08` | Active `CLAIMED` row skipped by `cleanupExpiredAuthRecords()` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/` or `src/`. |
| `TC-B-09` | `QUARANTINED` `< 7d` preserved, `>= 7d` purged while `oauth_reconciliation_issues` preserved | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/` or `src/`. |

#### Track C Tests (`15` Tests: `TC-ENC-01`–`TC-ENC-15`)
| Test ID | `B.0.6` Description Summary | Classification Status | Repository / Prototype Basis |
| :--- | :--- | :--- | :--- |
| `TC-ENC-01` | Schema-drift parity (`0001`–`0039` vs. 17 tables / 28 pairs) | **`PROPOSED_NOT_IMPLEMENTED`** | `encryption-rotation.ts:160-262` currently covers only 8 tables / 11 pairs. |
| `TC-ENC-02` | Full 17-table / 28-pair `v1` -> `v2` rotation & `retireLegacyD1AutoKey()` | **`PROPOSED_NOT_IMPLEMENTED`** | `tests/f01-encryption.test.ts:113-263` seeds only 6 records across 6 pre-0039 tables. |
| `TC-ENC-03` | Empty-table (`verified_empty_table`) & nullable (`verified_absent_nullable`) classification -> `28/28` | **`PROPOSED_NOT_IMPLEMENTED`** | No `PairVerificationSummary` in `src/`. |
| `TC-ENC-04` | Valid terminal sentinels (`[CONSUMED]`, `[QUARANTINED]`, `[REVOKED]`) -> `verified_terminal_sentinel` | **`PROPOSED_NOT_IMPLEMENTED`** | Only `oauth_states` `[CONSUMED]` partially tested pre-0039 in `f01-encryption.test.ts`. |
| `TC-ENC-05` | Pre-retirement check with unrotated `v1` blocks `retireLegacyD1AutoKey()` across all 28 pairs | **`PROPOSED_NOT_IMPLEMENTED`** | Pre-0039 partial version exists in `f01-encryption.test.ts:224-225` (8 tables only). |
| `TC-ENC-06` | `listRowsStrict()` SQL/table error -> `'not_inspected'`, `tableErrors.length = 1`, retirement refused | **`PROPOSED_NOT_IMPLEMENTED`** | `encryption-rotation.ts:118-128` still uses silent `listRowsSafe()` returning `[]`! |
| `TC-ENC-07` | Half-populated pair `(ct && !iv)` or `(!ct && iv)` -> `'failed'`, retirement blocked | **`PROPOSED_NOT_IMPLEMENTED`** | `checkCell()` at `encryption-rotation.ts:140` silently skips `if (!ciphertext \|\| !iv) return;`! |
| `TC-ENC-08` | Missing required pair (`!ct && !iv` when `requiredWhenActive`) -> `'failed'`, retirement blocked | **`PROPOSED_NOT_IMPLEMENTED`** | Not implemented outside `oauth_states` (`encryption-rotation.ts:224`). |
| `TC-ENC-09` | Forged / unpaired sentinel (`[QUARANTINED]` without `quarantined_at`, `[REVOKED]` on `'verified'`) -> `'failed'` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `src/` or `tests/`. |
| `TC-ENC-10` | Active `CLAIMED` pending row (`claim_expires_at > now`) -> `'deferred_active_claim'`, blocks retirement | **`PROPOSED_NOT_IMPLEMENTED`** | `deferredActiveClaims` not in `src/` or `tests/`. |
| `TC-ENC-11` | Expired orphan `claim_id` (`claim_expires_at <= now`) rotates normally -> `28/28` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `src/` or `tests/`. |
| `TC-ENC-12` | `cloudflare_turnstile_configs` PK `organization_id` (`idColumn: 'organization_id'`) | **`PROPOSED_NOT_IMPLEMENTED`** | Table absent from `encryption-rotation.ts`. |
| `TC-ENC-13` | `application_installation_secrets` trigger (`0037:219-232`) compatibility during rotation | **`PROPOSED_NOT_IMPLEMENTED`** | Table absent from `encryption-rotation.ts`. |
| `TC-ENC-14` | `project_git_triggers` shared `key_version` dual-pair atomic rotation (`webhook_secret` + `github_token`) | **`PROPOSED_NOT_IMPLEMENTED`** | `encrypted_github_token` (`0018`) absent from `encryption-rotation.ts:187-194,393-409`. |
| `TC-ENC-15` | Transient KV `mfa_pending` & `oauth_exchange` `>= 15m` `ENCRYPTION_KEY_PREVIOUS` overlap window | **`PROPOSED_NOT_IMPLEMENTED`** | No multi-key transient KV test in `tests/`. |

### 6.3 Reconciled Summary Counts (`B.0.6` 34-Test Matrix)
- **Total Defined `B.0.6` Tests:** **34** (`10` Track A + `9` Track B + `15` Track C)
- **Executed:** **0**
- **`EXECUTED_PASS`:** **0**
- **`EXECUTED_FAIL`:** **0**
- **`SOURCE_EXISTS_NOT_EXECUTED`:** **0**
- **`PROPOSED_NOT_IMPLEMENTED`:** **34**
- **`BLOCKED`:** **0**
- **`NOT_APPLICABLE`:** **0**
- **Reconciliation Check:** `0 + 0 + 0 + 34 + 0 + 0 = 34` (100% accounted for; `0` discrepancies).

### 6.4 Separate Non-Inflating Evidence Ledger (`[VERIFIED FACT]`)
- **Pre-0039 Existing Vitest Files Inspected (Not Re-Run in B.0.7):**
  - `tests/f01-encryption.test.ts` (509 lines): Pre-0039 encryption/rotation tests across 6 legacy tables; does **not** cover 17 tables / 28 pairs / `verifiedPairs` / `deferredActiveClaims` / `listRowsStrict()`.
  - `tests/cbiv-broker-hardening.test.ts` (e.g., `:1197-1330`), `tests/cloudflare-oauth-permissions.test.ts` (e.g., `:3337-3620`): Pre-0039 `/confirm` functional tests using legacy inline SQLite calls without `0039` leases, triggers, or quarantine.
  - `tests/production-deploy-hardening.test.ts` & `tests/p0-p1-remediation.test.ts`: Test `inspectMigrationSqlSafety()` on `0001`–`0038`.
- **Isolated `:memory:` `node:sqlite` (`DatabaseSync`) + `inspectMigrationSqlSafety()` Prototype Runs Executed During B.0.7:**
  - Confirmed SQLite trigger logic for `B.0.7` Track A (expired claim quarantine block + live claim quarantine pass, direct + broker) and Track B (Scenarios `B1` and `B6-a`), plus `inspectMigrationSqlSafety('0039_b07_test.sql', b07Sql) === []`. These prove SQL/trigger semantics only and do **not** count toward the 34 unimplemented acceptance tests above.

---

## 7. Track D — Encryption Pair-State Reconciliation

### 7.1 Resolving the `"6"` vs. `"7"` Pair-State Count Contradiction (`[VERIFIED FACT]` + `[PROPOSED CORRECTION]`)
- **Exact Contradiction Found in `B.0.6`:**
  - `B.0.6:33` (`Section 1`): *"across all **6 pair states** (`verified_decrypted`, `verified_absent_nullable`, `verified_empty_table`, `verified_terminal_sentinel`, `deferred_active_claim`, `failed`/`not_inspected`)"* — erroneously collapses two distinct states (`'failed'` and `'not_inspected'`) with a slash!
  - `B.0.6:622` (`Section 8.1`) & `B.0.6:760` (`Section 12`): write *"6-state"* and *"6-Category"*.
  - `B.0.6:629-636` (`Section 8.2` TypeScript contract): defines **7** distinct string literals in `PairVerificationClassification`:

| # | `PairVerificationClassification` Literal | Mutually Exclusive Entry Condition | Increments `verifiedPairs`? | Included in `verifiedTables`? | Effect on `report.ok` & `retireLegacyD1AutoKey()` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | `'verified_decrypted'` | `inspected && completenessMatched && failedRows === 0 && deferredActiveClaimRows === 0 && decryptedRows >= 1` | **Yes (+1)** *(Qualifying 1/4)* | Eligible (if all table pairs qualify) | Passes |
| **2** | `'verified_absent_nullable'` | `inspected && completenessMatched && tableRowCount > 0 && failedRows === 0 && deferredActiveClaimRows === 0 && decryptedRows === 0 && validSentinelRows === 0 && absentNullableRows === tableRowCount` *(requires `!pair.requiredWhenActive`)* | **Yes (+1)** *(Qualifying 2/4)* | Eligible | Passes |
| **3** | `'verified_empty_table'` | `inspected && completenessMatched && tableRowCount === 0 && failedRows === 0 && deferredActiveClaimRows === 0` | **Yes (+1)** *(Qualifying 3/4)* | Eligible | Passes |
| **4** | `'verified_terminal_sentinel'` | `inspected && completenessMatched && tableRowCount > 0 && failedRows === 0 && deferredActiveClaimRows === 0 && decryptedRows === 0 && validSentinelRows >= 1 && (validSentinelRows + absentNullableRows === tableRowCount)` | **Yes (+1)** *(Qualifying 4/4)* | Eligible | Passes |
| **5** | `'deferred_active_claim'` | `inspected && deferredActiveClaimRows >= 1 && failedRows === 0` | **No (0)** *(Blocking 1/3)* | **Excluded** | Forces **`ok = false`**, **BLOCKS retirement** (`deferredActiveClaims > 0`) |
| **6** | `'failed'` | `inspected && (!completenessMatched \|\| failedRows >= 1)` *(decrypt error, half-populated pair, missing required pair, or unpaired sentinel)* | **No (0)** *(Blocking 2/3)* | **Excluded** | Forces **`ok = false`**, **BLOCKS retirement** |
| **7** | `'not_inspected'` | `!inspected` *(table `SELECT` threw SQL/schema error -> recorded in `tableErrors`, or aborted before loop)* | **No (0)** *(Blocking 3/3)* | **Excluded** | Forces **`ok = false`**, **BLOCKS retirement** (`tableErrors.length > 0`) |

- **Authoritative Count Reconciliation:** **`4` Passing/Counted States + `3` Blocking/Non-Verified States = `7` Total `PairVerificationClassification` States** (superseding `"6 pair states"` / `"6-state"` / `"6-Category"` at `B.0.6:33, 622, 760`). Every `PairVerificationSummary` enforces:
  `decryptedRows + absentNullableRows + validSentinelRows + deferredActiveClaimRows + failedRows === tableRowCount` (`completenessMatched = true`), and `pairSummaries.length === 28` always.

### 7.2 Complete Reconciled Inventory: 17 D1 Tables / 28 Encrypted Pairs + 2 Separate KV Prefixes (`[VERIFIED FACT]`)

Cross-verified directly against `migrations/0001`–`0038`:

| Table # | D1 Table (`17` Total) | Migration Source | Pair # | Ciphertext / IV Column Pair (`28` Total) | Nullability / Sentinel Policy |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | `users` | `0001:12-13` | 1 | `mfa_secret_encrypted` / `mfa_secret_iv` | Nullable (`NULL/NULL` if MFA off) |
| **2** | `cloudflare_accounts` | `0001:84-89` | 2, 3, 4 | `encrypted_api_token`/`api_token_iv`, `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | Nullable; `[REVOKED]` iff `status IN ('revoked','disconnected')` |
| **3** | `oauth_states` | `0001:114-115` | 5 | `code_verifier_encrypted` / `code_verifier_iv` | Required unless `[CONSUMED]`/`[QUARANTINED]` with `consumed_at IS NOT NULL` |
| **4** | `worker_bindings` | `0001:206-207` | 6 | `encrypted_value` / `value_iv` | Nullable when `plain_value` used |
| **5** | `worker_proxy_mappings` | `0004` (`0002`), `0007` | 7, 8 | `jwt_secret_encrypted`/`jwt_secret_iv`, `jwt_prev_secret_encrypted`/`jwt_prev_secret_iv` | Both nullable |
| **6** | `project_git_triggers` | `0004:19-20`, `0018` | 9, 10 | `encrypted_webhook_secret`/`webhook_secret_iv`, `encrypted_github_token`/`github_token_iv` | #9 required (`NOT NULL` in `0004`), #10 nullable; share `key_version` |
| **7** | `alert_webhooks` | `0004:84-85` | 11 | `encrypted_signing_secret` / `signing_secret_iv` | Nullable |
| **8** | `user_oauth_states` | `0005:135-136` | 12 | `code_verifier_encrypted` / `code_verifier_iv` | Required unless `[CONSUMED]`/`[QUARANTINED]` with `consumed_at IS NOT NULL` |
| **9** | `cloudflare_oauth_pending` | `0013:35-38` | 13, 14 | `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | #13 required unless `[CONSUMED]`/`[QUARANTINED]`; #14 nullable; defer active `CLAIMED` |
| **10** | `broker_installations` | `0014:16-20`, `0015` | 15, 16, 17, 18 | `installation_secret_*`, `verification_token_*`, `previous_installation_secret_*`, `pending_installation_secret_*` | #15 required unless `[REVOKED]` + `status='revoked' && revoked_at`; #16–#18 nullable; share `key_version` |
| **11** | `broker_oauth_states` | `0014:37-40` | 19, 20 | `nonce_encrypted`/`nonce_iv`, `code_verifier_encrypted`/`code_verifier_iv` | Required unless `[CONSUMED]`/`[REVOKED]` with `consumed_at IS NOT NULL` |
| **12** | `broker_oauth_pending` | `0014:78-81` | 21, 22 | `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | #21 required unless `[CONSUMED]`/`[QUARANTINED]`/`[REVOKED]`; #22 nullable; defer active `CLAIMED` |
| **13** | `cloudflare_oauth_connections` | `0017:28-31` | 23, 24 | `encrypted_access_token`/`access_token_iv`, `encrypted_refresh_token`/`refresh_token_iv` | Nullable when `status IN ('disconnected','revoked')` or `[REVOKED]` |
| **14** | `cloudflare_turnstile_configs` | `0020:7-8` | 25 | `encrypted_secret_key` / `secret_key_iv` | Nullable; **PK `organization_id`** (no `id` col) |
| **15** | `ai_provider_credentials` | `0021:12-13` | 26 | `encrypted_secret` / `secret_iv` | Required (`NOT NULL`) |
| **16** | `project_build_runners` | `0022:35-36` | 27 | `encrypted_auth_token` / `auth_token_iv` | Nullable |
| **17** | `application_installation_secrets` | `0036:90-91` | 28 | `encrypted_value` / `value_iv` | Required (`NOT NULL`); trigger `0037:219-232` safe `UPDATE` |

- **Separate Transient KV Prefixes (2 Prefixes, Excluded From `17`/`28` Counts):**
  1. `mfa_pending:${userId}` (`600s` TTL)
  2. `oauth_exchange:${sha256Hex(exchangeCode)}` (`120s` TTL)
  - Both expire naturally inside the mandatory **`>= 15 minute` `ENCRYPTION_KEY_PREVIOUS` operator overlap window** prior to removing `ENCRYPTION_KEY_PREVIOUS`.
- **Mandatory `retireLegacyD1AutoKey(env)` Gate (`[PROPOSED CORRECTION]`):** Refuses deletion of `_wm_system_secrets` (`auto_encryption_key`) and KV `system:auto_encryption_key` unless under primary `ENCRYPTION_KEY` alone (`ENCRYPTION_KEY_PREVIOUS: undefined`):
  `report.ok === true && report.tableErrors.length === 0 && report.failedRecords.length === 0 && report.deferredActiveClaims === 0 && report.verifiedTables.length === 17 && report.verifiedPairs === 28 && report.pairSummaries.length === 28 && report.pairSummaries.every(p => p.inspected && p.completenessMatched)`.

---

## 8. Track E — Cross-Track Consistency

`[VERIFIED FACT]` & `[PROPOSED CORRECTION]` Checking Tracks A–D together confirms zero remaining architectural or naming contradictions:

1. **DDL Synchronization (`Migration 0039` + `d1-bootstrap.ts`):**
   - `cloudflare_oauth_pending_new` and `broker_oauth_pending` support identical temporal `CLAIMED` semantics (`claim_id`, `claimed_at`, `claim_expires_at`, `claim_attempts`, `commit_manifest_json`), quarantine metadata (`quarantined_at`, `quarantine_reason`), `CHECK (quarantined_at IS NULL OR claim_id IS NULL)`, and table-specific scope `CHECK` compatibility (`'unknown_unconfirmed'` vs. `'unknown_omitted'`).
   - `oauth_confirm_commit_verifier` (`pending_table, pending_id, organization_id, claim_id, audit_log_id, expected_mode, commit_now_iso`) serves both **consume** (`expected_mode = 'consume'`, non-null `claim_id`) and **quarantine** (`expected_mode = 'quarantine'`, nullable `claim_id`) batches across both pending tables cleanly without creating any orphan rows (`BEFORE INSERT` always ends in `RAISE(IGNORE)`).
   - Step 9 triggers (`trg_cf_oauth_pending_atomic_consume`, `trg_broker_oauth_pending_atomic_consume`, `trg_cf_oauth_pending_quarantine_guard`, `trg_broker_oauth_pending_quarantine_guard`, `trg_audit_logs_oauth_confirm_requires_claim`, `trg_oauth_confirm_commit_verifier_insert`) compose cleanly with `B.0.2` triggers `9.1`–`9.5` and pass `inspectMigrationSqlSafety()` with **`[]`**.
2. **Active-Lease Protection End-to-End:**
   - `POST /confirm` acquire (`PENDING -> CLAIMED`), `POST /confirm` quarantine (`CLAIMED -> QUARANTINED`), `POST /confirm` commit (`CLAIMED -> CONSUMED`), `GET /pending` / Step 2 pre-claim quarantine (`PENDING -> QUARANTINED`), `auth-cleanup.ts` purge (`EXPIRED/CONSUMED/QUARANTINED -> PURGED`), and `encryption-rotation.ts` (`deferred_active_claim` + `deferredActiveClaims === 0` retirement gate) all evaluate the **exact same active-lease boundary** (`claim_id IS NOT NULL AND claim_expires_at > :nowIso AND expires_at > :nowIso AND consumed_at IS NULL AND quarantined_at IS NULL`).
3. **Zero Impact on Non-Confirm Audit Paths:**
   - `trg_audit_logs_oauth_confirm_requires_claim` only intercepts `NEW.status = 'success' AND NEW.action IN ('account.connect_oauth_confirm', 'account.broker_oauth_confirm')`, leaving `selectAccounts = 0` (`action: 'account.connect_oauth'` at `src/worker/routes/accounts.ts:1973` and broker callback audit actions), failed audit logs (`status = 'failure'`), and quarantine audit logs (`action = 'account.pending_oauth_quarantined'`) completely unaffected.

---

## 9. Outstanding Blockers

| Blocker ID | Blocker Description | Why It Blocks Implementation Sign-Off / Cutover |
| :--- | :--- | :--- |
| **`BLK-01`** | **Migration `0039` Not Authored or Applied** | `migrations/` still stops at `0038_cloudflare_oauth_permissions.sql`; `src/worker/d1-bootstrap.ts` lists 38 migrations (`0039` triggers, `last_oauth_claim_id`, `commit_manifest_json`, `oauth_confirm_commit_verifier`, `oauth_reconciliation_*` do not exist). |
| **`BLK-02`** | **Application Code Refactoring Not Implemented** | `src/worker/routes/accounts.ts`, `src/worker/routes/broker.ts`, `src/worker/services/encryption-rotation.ts`, `src/worker/services/auth-cleanup.ts`, `credentials.ts`, and `cloudflare-integrations.ts` still run pre-0039 logic (8-table `listRowsSafe`, no claim leases, no verifier batches). |
| **`BLK-03`** | **34 Acceptance Tests (`TC-A-*`, `TC-B-*`, `TC-ENC-*`) Are Unimplemented & Unexecuted** | `0/34` tests exist in `tests/` (`PROPOSED_NOT_IMPLEMENTED = 34`); neither new failure-injection/race/encryption suites nor full regression Vitest suites for `0039` have been executed. |
| **`BLK-04`** | **Missing `.git` Metadata in Workspace** | No `.git` directory exists in `/app/applet`; pre-edit baseline integrity must rely on file checksums / explicit backup snapshot prior to Phase 1F-B edits. |
| **`BLK-05`** | **Unrelated Schema Defect Flagged (`sites-apps-service.ts:1684`)** | Queries non-existent `encrypted_secret` instead of `encrypted_secret_key` on `cloudflare_turnstile_configs`; out of `0039` scope, retained for Phase 1F-B / Phase 2 cleanup. |
| **`BLK-06`** | **Live Cloudflare D1 Trigger & Probe Latency Unverified** | `[UNVERIFIED ASSUMPTION]` Remote D1 `json_each` + trigger execution latency for large multi-account batches (`> 50` accounts) requires staging smoke benchmarking once Phase 1F-B is implemented. |

---

## 10. Required Implementation Conditions

Before requesting or granting final Phase 1F-B implementation/deployment sign-off, all of the following conditions are **mandatory**:

1. **Authoritative Design Chain Binding:** Treat `B.0.4` -> `B.0.5` -> `B.0.6` -> **`B.0.7`** as an ordered override chain where `B.0.7` Sections 4–7 amend `B.0.6:572-574, 589` (`CLAIMED -> QUARANTINED`), `B.0.6:104-110, 338-398` (`oauth_confirm_commit_verifier` + trailing trigger + `trg_audit_logs_oauth_confirm_requires_claim`), `B.0.6:34` (test execution matrix honesty), and `B.0.6:33, 622, 760` (`7` pair states).
2. **Migration `0039` Implementation & Safety Check:** Author `migrations/0039_*.sql`, register it in `src/worker/d1-bootstrap.ts`, and verify `inspectMigrationSqlSafety()` returns `[]` alongside `verifyLocalDatabaseIntegrity()`.
3. **Shared Transaction Batch Builders:** Implement shared `buildDirectConfirmBatch()`, `buildBrokerConfirmBatch()`, and `buildPendingQuarantineBatch()` helpers so no handler can omit `stmt_k`, `stmt_{k+1}` (`oauth_confirm_commit_verifier`), `last_oauth_claim_id`, or claim-fenced `WHERE` predicates.
4. **Full 17-Table / 28-Pair Encryption Engine:** Implement `ENCRYPTED_D1_INVENTORY` (17 tables / 28 pairs), `listRowsStrict()`, 7-state `PairVerificationClassification`, `completenessMatched`, `verifiedPairs === 28`, and `deferredActiveClaims === 0` in `src/worker/services/encryption-rotation.ts`.
5. **Implement & Execute All 34 Acceptance Tests + Existing Regressions:** Implement and pass all 10 `TC-A-*`, 9 `TC-B-*`, and 15 `TC-ENC-*` Vitest tests alongside existing `tests/` suites before staging deployment.

---

## 11. Final Verdict

| Audit Track | Verdict | Summary |
| :--- | :--- | :--- |
| **Track A — Expired Claim Quarantine Safety** | **CONDITIONAL PASS** | Exact `WHERE` (`claim_expires_at > :qNowIso AND expires_at > :qNowIso`) + `BEFORE UPDATE` triggers (`QUARANTINE_DECRYPT_REQUIRES_LIVE_CLAIM`) designed and SQLite-prototyped; awaits `0039`/route implementation & `TC-B-04/05`. |
| **Track B — Audit-Only Batch & Verifier Integrity** | **CONDITIONAL PASS** | Verifier `audit_log_id` + `expected_mode` (`consume`/`quarantine`) + `B6-a` fix + `trg_audit_logs_oauth_confirm_requires_claim` closed `B1`–`B6` cleanly without modifying `audit_logs`; awaits implementation & `TC-A-*`. |
| **Track C — Test Execution Evidence Matrix** | **CONDITIONAL PASS** | Overstated execution corrected: `0/34` implemented/executed (`34 PROPOSED_NOT_IMPLEMENTED`); SQLite prototype proofs and legacy pre-0039 Vitest files cleanly segregated. |
| **Track D — Encryption Pair-State Reconciliation** | **PASS** | `6` vs. `7` classification contradiction fully reconciled (`4` counted + `3` blocking = `7`), matching `17` D1 tables / `28` pairs + `2` transient KV prefixes across all migrations `0001`–`0038`. |
| **Track E — Cross-Track Consistency** | **CONDITIONAL PASS** | Complete DDL/service/route/cleanup/rotation alignment verified across `B.0.4`–`B.0.7`; blocked only on unimplemented Migration `0039`, TypeScript changes, and test execution. |

### Authoritative Overall Verdict

**`CONDITIONAL PASS`**

*The `B.0.6` + `B.0.7` Migration `0039` design specification is now internally consistent, technically sound across all five tracks, and ready to implement upon explicit user authorization; however, approval for **complete / deployment readiness** remains conditional until Migration `0039`, all runtime TypeScript refactors, and all 34 (`TC-A-01..10`, `TC-B-01..09`, `TC-ENC-01..15`) plus regression tests are implemented and pass.*

---

## 12. Files Inspected

- `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md` (lines 1–795, baseline under audit)
- `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md` (lines 330–495, inventory & supersedes check)
- `migrations/0001_initial.sql` (including lines 330–360 `audit_logs` & initial encrypted tables)
- `migrations/0013_platform_integrations.sql` (lines 1–101, `cloudflare_oauth_pending`)
- `migrations/0014_central_broker_integration.sql` (lines 1–105, `broker_installations`, `broker_oauth_states`, `broker_oauth_pending`)
- `migrations/0004_platform_extensions.sql`, `0005_identity_and_rbac.sql`, `0007_jwt_rotation.sql`, `0015_broker_hardening.sql`, `0017_cloudflare_oauth_integrations.sql`, `0018_phase1_reliability_and_reconciliation.sql`, `0020_phase2b_security_center.sql`, `0021_phase2c_ai_and_gateway.sql`, `0022_phase2d_wrangler_and_provisioning.sql`, `0036_phaseE_guided_installations.sql`, `0037_phaseE_integrity_closeout.sql`, `0038_cloudflare_oauth_permissions.sql` (verified `38` total migrations, 17 tables / 28 encrypted column pairs)
- `src/worker/routes/accounts.ts` (lines 1950–2000, 2340–2450)
- `src/worker/routes/broker.ts` (lines 1825–1877)
- `src/worker/services/encryption-rotation.ts` (lines 1–599)
- `scripts/migrate-d1.ts` (lines 1–212)
- `tests/f01-encryption.test.ts` (lines 1–280), `tests/cbiv-broker-hardening.test.ts`, `tests/cloudflare-oauth-permissions.test.ts`, `tests/production-deploy-hardening.test.ts`, `tests/p0-p1-remediation.test.ts` (plus `grep` scan across all `68` files in `tests/` and all files in `src/`)

---

## 13. Files Created and Modified

- **Created:** `PHASE_1F_B0_7_FINAL_CLARIFICATION_AUDIT.md` *(this audit report only)*
- **Modified:** **None** *(zero source, test, migration, configuration, or prior `B.0`–`B.0.6` files were modified).*

---

## 14. Explicit Non-Implementation Declaration

This task was executed strictly as a **read-only clarification audit**:
- Migration `0039` was **NOT** implemented or executed.
- No existing migrations (`0001_initial.sql`–`0038_cloudflare_oauth_permissions.sql`) were modified or deleted.
- No application source code (`src/`), test files (`tests/`), `scripts/`, `package.json`, `wrangler.toml`, or `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md` were modified.
- No local, staging, or production Cloudflare D1 databases, KV namespaces, R2 buckets, secrets, or deployments were mutated.
- No Git commits, branches, or external repository accesses were performed (`.git` metadata does not exist in `/app/applet`).
