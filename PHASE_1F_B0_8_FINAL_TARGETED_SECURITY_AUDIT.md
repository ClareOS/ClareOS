# Phase 1F-B0.8 — Final Targeted Security Clarification Audit
## Exact OAuth Claim-to-Audit Binding & Quarantine Trigger Coverage

**Document Status:** Read-Only Final Targeted Security Audit (`B.0.8`) — **Design & Audit Artifact Only**  
**Accepted Baseline Preserved:** `PHASE_1F_B0_7_FINAL_CLARIFICATION_AUDIT.md` (`B.0.7`, preserved untouched)  
**Supporting Design Chain:** `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md` (`B.0.4`), `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md` (`B.0.5`), `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md` (`B.0.6`), `PHASE_1F_B0_7_FINAL_CLARIFICATION_AUDIT.md` (`B.0.7`)  
**Execution & Mutation Boundary:** Strictly read-only. Zero application source code, tests, existing migrations (`0001`–`0038`), `d1-bootstrap.ts`, configs, workflows, or prior reports (`B.0`–`B.0.7`) were modified. Migration `0039` was neither created nor executed. All SQL experiments ran solely inside ephemeral `:memory:` SQLite (`node:sqlite` `DatabaseSync`) plus static `inspectMigrationSqlSafety()`. No `.git` repository exists in `/app/applet`.

---

## Legend of Epistemic Tags

- `[VERIFIED FACT]` — Directly observed in existing repository source files, `migrations/0001`–`0038`, `B.0.4`–`B.0.7`, isolated `:memory:` `node:sqlite` (`DatabaseSync`) experiments, or `inspectMigrationSqlSafety()` during this audit.
- `[PROPOSED CORRECTION]` — Unimplemented SQL, trigger, schema, TypeScript, or test specification defined in `B.0.8` to resolve `B08-01` and `B08-02` prior to Phase 1F-B implementation sign-off.
- `[UNVERIFIED ASSUMPTION]` — Live Cloudflare D1 production/staging execution behavior that cannot be observed in a local read-only audit.

---

## 1. Executive Summary

`[VERIFIED FACT]` This narrowly scoped security audit inspects `PHASE_1F_B0_7_FINAL_CLARIFICATION_AUDIT.md` (`B.0.7`) and the existing repository schema/code (`migrations/0001`–`0038`, `src/worker/security.ts`, `src/worker/routes/accounts.ts`, `src/worker/routes/broker.ts`, `src/worker/d1-bootstrap.ts`) to resolve **exactly two remaining security issues**:

1. **`B08-01` — Exact Audit-Log Claim Binding (Resolved in Section 4 / Track A):**
   - **Verified Gap:** `B.0.7:221-252` defines `trg_audit_logs_oauth_confirm_requires_claim` checking only `p.organization_id = NEW.organization_id` (plus generic `p.claim_id IS NOT NULL` / unexpired timestamps). Moreover, existing `audit_logs` inserts (`accounts.ts:2423-2437`, `broker.ts:1862-1870`) set `resource_type = 'cloudflare_account'`, `resource_id = NULL`, and omit pending/claim identifiers from `details_json`. Consequently, an organization with an active claim on pending record `A` would let pending record `B` (with an expired, replaced, missing, or cross-user claim) pass `trg_audit_logs_oauth_confirm_requires_claim`.
   - **Resolution (`[PROPOSED CORRECTION]`):** Adopts **Combined Option A + Option B** (no new authorization table, zero schema alteration to `audit_logs`):
     - **Option A (`details_json` + `actor_user_id` binding):** Every successful confirmation audit row (`status = 'success'`, `action IN ('account.connect_oauth_confirm', 'account.broker_oauth_confirm')`) carries non-secret `pendingTable`, `pendingId`, `claimId`, and `commitEventId` in `details_json` (verified safe against `SENSITIVE_AUDIT_KEY_RE` at `src/worker/security.ts:1502-1504`), with `actor_user_id = auth.userId`. `trg_audit_logs_oauth_confirm_requires_claim` enforces exact `(pendingTable, pendingId, organization_id, actor_user_id = p.user_id, claimId)` matching against a live unexpired `CLAIMED` row in the matching pending table, and rejects duplicate confirm-success audit rows for the same `(pendingId, claimId)` (`AUDIT_CONFIRM_DUPLICATE_FOR_CLAIM`).
     - **Option B (`trg_*_atomic_consume` + `oauth_confirm_commit_verifier` binding):** Both consume triggers and `trg_oauth_confirm_commit_verifier_insert` additionally verify `a.actor_user_id`, `a.action`, `a.status = 'success'`, `details_json` (`pendingTable`, `pendingId`, `claimId`, `commitEventId`), and `commit_manifest_json` (`auditLogId`, `claimId`, `commitEventId`).
2. **`B08-02` — Post-Claim Payload-Invalid Quarantine Trigger Coverage (Resolved in Section 5 / Track B):**
   - **Verified Gap:** `B.0.7:133-162` scaffolds `trg_cf_oauth_pending_quarantine_guard` and `trg_broker_oauth_pending_quarantine_guard` strictly `WHEN ... NEW.quarantine_reason = 'PENDING_DECRYPT_FAILED'`. Because `PENDING_PAYLOAD_INVALID` was shared across both pre-claim (`PENDING -> QUARANTINED`) and post-claim (`CLAIMED -> QUARANTINED`), `B.0.7`'s trigger gives **zero** DB-level protection when a post-claim payload-invalid transition omits `claim_expires_at > :qNowIso` or runs on an expired/consumed/already-quarantined row or with an invalid `quarantine_reason`.
   - **Resolution (`[PROPOSED CORRECTION]`):** Preserves HTTP response `422 PENDING_OAUTH_PAYLOAD_INVALID` for callers while cleanly splitting DB `quarantine_reason` semantics and guarding **all** transitions into `quarantined_at IS NOT NULL`:
     - **Universal invariants:** Reject already quarantined (`QUARANTINE_ALREADY_QUARANTINED`), already consumed (`QUARANTINE_ALREADY_CONSUMED`), expired record (`OLD.expires_at <= NEW.quarantined_at` -> `QUARANTINE_EXPIRED_RECORD`), invalid/empty/null `quarantine_reason` (`QUARANTINE_INVALID_REASON`), and un-scrubbed `claim_id`/`claimed_at`/`claim_expires_at` (`CHECK` + trigger).
     - **Path 1 — Pre-claim (`'PENDING_PAYLOAD_INVALID'`):** Allowed ONLY when NO live claim exists (`OLD.claim_id IS NULL OR OLD.claim_expires_at <= NEW.quarantined_at`); blocked on any active claim (`QUARANTINE_PRECLAIM_BLOCKED_BY_LIVE_CLAIM`).
     - **Path 2 — Post-claim (`'PENDING_POST_CLAIM_PAYLOAD_INVALID'` and `'PENDING_DECRYPT_FAILED'`):** Allowed ONLY when an exact live unexpired claim exists (`OLD.claim_id IS NOT NULL AND OLD.claimed_at IS NOT NULL AND OLD.claim_expires_at > NEW.quarantined_at AND NEW.claim_id IS NULL`), otherwise aborts with `QUARANTINE_POSTCLAIM_REQUIRES_LIVE_CLAIM`. Applied identically across `cloudflare_oauth_pending` and `broker_oauth_pending`.

- **Track Verdicts:** Track A **CONDITIONAL PASS** | Track B **CONDITIONAL PASS** | Track C **CONDITIONAL PASS**
- **Overall Verdict:** **`CONDITIONAL PASS`** — Both `B08-01` and `B08-02` are fully resolved at the design level and demonstrated in isolated `:memory:` `node:sqlite` experiments + `inspectMigrationSqlSafety()` (`[]`); implementation of Migration `0039`, application refactoring, acceptance tests (`0/24` B.0.8 tests and `0/34` B.0.6/B.0.7 tests executed), and remote D1 staging validation remain outstanding.

---

## 2. Scope and Read-Only Verification

### 2.1 Repository & Git Baseline (`[VERIFIED FACT]`)
- **Git Metadata Availability:** `/app/applet` contains **no `.git` directory** (`ls -la .git` returns `ls: cannot access '.git': No such file or directory`). Commit history, branch status, and `git diff` cannot be checked (`NOT VERIFIED` via Git).
- **Unmodified Baseline:**
  - `migrations/` contains **38** SQL files (`0001_initial.sql` through `0038_cloudflare_oauth_permissions.sql`), matching `src/worker/d1-bootstrap.ts`. No `0039_*.sql` exists.
  - `PHASE_1F_B0_7_FINAL_CLARIFICATION_AUDIT.md` and `B.0`–`B.0.6` remain completely untouched.
  - Zero edits were made to `src/`, `tests/`, `scripts/`, `migrations/`, `package.json`, `wrangler.toml`, or local/remote databases/KV.

### 2.2 Read-Only Verification Executed During B.0.8 (`[VERIFIED FACT]`)
1. **Schema & Source Inspection:** Directly inspected `migrations/0001_initial.sql:338-351`, `0013_platform_integrations.sql:30-49`, `0014_central_broker_integration.sql:60-90`, `0018_phase1_reliability_and_reconciliation.sql:1-57`, `0038_cloudflare_oauth_permissions.sql:1-44`, `src/worker/security.ts:1502-1577`, `src/worker/routes/accounts.ts:1958-1990, 2075-2450`, `src/worker/routes/broker.ts:1635-1877`, and `PHASE_1F_B0_4` / `B.0.5` / `B.0.6` / `B.0.7`.
2. **Static SQL Safety Validation (`npx tsx`):** Ran `inspectMigrationSqlSafety('0039_b08_test.sql', b08Ddl)` on the revised `B.0.8` index, triggers, and `oauth_confirm_commit_verifier` DDL -> **`[]`** (`0` violations).
3. **Isolated `:memory:` SQLite (`node:sqlite` `DatabaseSync`) Experiments (Two Runs):**
   - Verified `A01`–`A06`, `A08`–`A12` + duplicate confirm audit rejection (`A10b`) and Track B cases `B01`, `B02`/`B10`, `B04`, `B05`/`B12`, `B06`, `B08`, `B09`, `B11`, and pre-claim-on-live-claim block in Run 1; verified `A07`, `B07` (`consumed_at` populated -> `QUARANTINE_ALREADY_CONSUMED`), and incomplete audit-only batch borrowing own active claim (`ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME`, `audit_logs` count = `0`) in Run 2.
   - *(Note: Run 1 exposed an omitted `consumed_at` column in the synthetic `pConsumed` fixture for `B07`, corrected and re-verified cleanly in Run 2.)*

---

## 3. B.0.7 Baseline Preservation

`[VERIFIED FACT]` `PHASE_1F_B0_7_FINAL_CLARIFICATION_AUDIT.md` remains preserved unaltered as the accepted baseline. Only the two targeted clauses below are superseded/strengthened by `B.0.8`:

| `B.0.7` Baseline Element | Preservation Status | Targeted `B.0.8` Amendment |
| :--- | :--- | :--- |
| **`B.0.7` §4.2 SQL `WHERE` for `CLAIMED -> QUARANTINED` & Track A lease checks** | **Preserved** | Retained (`claim_expires_at > :qNowIso AND expires_at > :qNowIso`); trigger guard expanded from `'PENDING_DECRYPT_FAILED'`-only to **all** transitions into `quarantined_at IS NOT NULL` via two disjoint lifecycle paths (Section 5). |
| **`B.0.7` §5.2 `oauth_confirm_commit_verifier` (`audit_log_id`, `expected_mode`, `B6-a` fix)** | **Preserved + Strengthened** | Retained zero-row verifier structure; strengthened `trg_audit_logs_oauth_confirm_requires_claim` from org-wide matching to exact `(pendingTable, pendingId, organization_id, actor_user_id, claimId, commitEventId)` binding, and bound `commit_manifest_json` + `details_json` inside `trg_*_atomic_consume` & `trg_oauth_confirm_commit_verifier_insert` (Section 4). |
| **`B.0.7` §6 (Track C Test Execution Matrix `0/34` `PROPOSED_NOT_IMPLEMENTED`)** | **Preserved** | Honesty model preserved identically; `24` new B.0.8-specific tests (`A01`–`A12`, `B01`–`B12`) reported in separate Track A / Track B matrices (`0/24` implemented/executed). |
| **`B.0.7` §7 (7 `PairVerificationClassification` states, `17` D1 tables / `28` pairs, `2` transient KV prefixes)** | **Preserved** | Untouched (`0` changes to encryption inventory or retirement gates). |

---

## 4. Track A — Exact Audit-Log Claim Binding (`B08-01`)

### 4.1 Verified Existing Schema & Current Audit Gap (`[VERIFIED FACT]`)

Inspecting migrations `0001`–`0038` and `B.0.4`–`B.0.7` establishes the exact column and index inventory:

| Table | Source | Exact Columns Relevant to Claim-to-Audit Binding | Existing Indexes | Gap Under Current Code / `B.0.7` |
| :--- | :--- | :--- | :--- | :--- |
| **`audit_logs`** | `0001_initial.sql:338-351`, `d1-bootstrap.ts:388-400` | `id`, `organization_id`, `actor_user_id`, `action`, `resource_type`, `resource_id`, `status` (`'success' \| 'failure' \| 'denied'`), `ip_address`, `details_json`, `created_at` | `idx_audit_logs_org(organization_id, created_at DESC)` | Pre-0039 `accounts.ts:2423-2437` and `broker.ts:1862-1870` set `resource_type = 'cloudflare_account'`, `resource_id = NULL`, and omit `pendingTable`/`pendingId`/`claimId`/`commitEventId` from `details_json`. `B.0.7` checks only `p.organization_id = NEW.organization_id`. |
| **`cloudflare_oauth_pending`** | `0013:30-48` + `0039` (`B.0.4`–`B.0.6`) | `id`, `organization_id`, `user_id`, `token_hash`, `encrypted_access_token`, `access_token_iv`, `encrypted_refresh_token`, `refresh_token_iv`, `expires_at`, `consumed_at`, `quarantined_at`, `quarantine_reason`, `claim_id`, `claimed_at`, `claim_expires_at`, `claim_attempts`, `commit_manifest_json` | `idx_cf_oauth_pending_org`, `_cleanup`, `_quarantined`, `_claim(claim_id, claim_expires_at)` | Holds exact `(id, organization_id, user_id, claim_id, claim_expires_at, expires_at, consumed_at, quarantined_at)` — never cross-checked by `pendingId`/`user_id`/`claimId` in `B.0.7` audit trigger. |
| **`broker_oauth_pending`** | `0014:60-88` + `0039` (`B.0.4`–`B.0.6`) | `id`, `organization_id`, `user_id`, `installation_id`, `token_hash`, `scope_grant_status` (`'full' \| 'partial' \| 'unknown_omitted'`), `encrypted_access_token`, `access_token_iv`, ..., `expires_at`, `consumed_at`, `quarantined_at`, `quarantine_reason`, `claim_id`, `claimed_at`, `claim_expires_at`, `claim_attempts`, `commit_manifest_json` | `idx_broker_oauth_pending_org`, `_cleanup`, `_quarantined`, `_claim` | Parallel direct/broker split requires `action` -> `pendingTable` binding (`'account.connect_oauth_confirm'` <-> `cloudflare_oauth_pending`; `'account.broker_oauth_confirm'` <-> `broker_oauth_pending`). |
| **`oauth_confirm_commit_verifier`** | `B.0.7:208-216` *(proposed)* | `pending_table`, `pending_id`, `organization_id`, `claim_id`, `audit_log_id`, `expected_mode`, `commit_now_iso` | None (always 0 rows; `RAISE(IGNORE)`) | `B.0.7` checks `a.id = NEW.audit_log_id` & `p.commit_manifest_json.auditLogId` without checking `a.action`, `a.status`, `a.actor_user_id`, or `a.details_json` vs. `NEW.pending_table`/`pending_id`/`claim_id`. |
| **`oauth_reconciliation_issues`** | `B.0.2:177-191` *(proposed)* | `id`, `run_id`, `organization_id`, `source_table`, `source_id`, `cf_account_id`, `issue_code`, `raw_evidence_json`, `resolution_status`, `created_at` | `idx_oauth_recon_issues_org_status` | Secret-free reconciliation audit trail; unrelated to confirm success binding except paired quarantine verification. |

**Verified Security Fact (`src/worker/security.ts:1502-1533`):** `SENSITIVE_AUDIT_KEY_RE` redacts keys matching `password|passwd|...|secret|token|apikey|api_key|jwt|authorization|cookie|credential|private_?key`. Therefore, structured confirmation metadata keys **`pendingTable`**, **`pendingId`**, **`claimId`**, and **`commitEventId`** contain zero secrets/tokens and pass `sanitizeAuditDetails()` intact without redaction.

### 4.2 Authoritative `B.0.7` Trigger Being Audited (`[VERIFIED FACT]`)

Exact `B.0.7:221-252` definition:
```sql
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
```
**Exact Flaw (`B08-01`):** Checking only `p.organization_id = NEW.organization_id` lets an audit record for pending record `B` (expired, replaced, missing claim, or belonging to another user) succeed whenever unrelated pending record `A` in the same organization happens to hold an active claim.

### 4.3 Evaluation of Implementation Approaches (`[PROPOSED CORRECTION]`)

| Option | Mechanism Evaluated | Advantages | Limitations / Sufficiency Assessment | Decision |
| :--- | :--- | :--- | :--- | :--- |
| **Option A — Extend audit event context (`details_json` + `actor_user_id`)** | Populate non-secret `{ pendingTable, pendingId, claimId, commitEventId }` in `audit_logs.details_json` (plus `actor_user_id = auth.userId`); validate in `trg_audit_logs_oauth_confirm_requires_claim`. | Zero DDL changes to `audit_logs`; preserves existing `resource_type = 'cloudflare_account'` / `resource_id` API compatibility; SQLite `json_extract()` stops **all** cross-record, cross-user, cross-org, cross-flow, and expired/replaced-claim borrowing on `INSERT`. | Alone, runs at `stmt_{k-1}` *before* `stmt_k` (`CLAIMED -> CONSUMED`): a caller citing an active `(pA, claimA)` who omits both `stmt_k` and `stmt_{k+1}` could write an audit row before `stmt_k` runs. | **ADOPTED (as Layer 1)** |
| **Option B — Transaction-scoped verifier (`oauth_confirm_commit_verifier` + `trg_*_atomic_consume`)** | Bind `audit_log_id`, `claim_id`, `pending_id`, `pending_table`, `actor_user_id`, `action`, `status = 'success'`, and `commitEventId` across `stmt_{k-1}` (`audit_logs`), `stmt_k` (`commit_manifest_json`), and `stmt_{k+1}` (`oauth_confirm_commit_verifier`). | Zero extra tables beyond `B.0.6` `oauth_confirm_commit_verifier`; guarantees `audit_logs` cannot commit inside `DB.batch()` unless the exact matching pending row transitions `[CONSUMED]` with matching `claim_id` & `commitEventId`. | Runs at `stmt_k` / `stmt_{k+1}`: cannot reject an external standalone `INSERT INTO audit_logs` outside `DB.batch()` if `B`'s claim happens to sit idle alongside `A`'s claim unless paired with Option A on `BEFORE INSERT ON audit_logs`. | **ADOPTED (as Layer 2, Paired With Option A)** |
| **Option C — Dedicated authorization record table** | Pre-insert a transaction-scoped `oauth_audit_authorizations` row before `audit_logs` and delete/consume it at `stmt_k`. | Separates authorization nonce into its own row. | Adds a new table, retention cleanup, and FK overhead **without closing the standalone-SQLite omission risk** (any buggy caller with DB write access could still insert an authorization + `audit_logs` and omit `stmt_k`). Redundant once Option A + Option B + shared batch builders exist. | **REJECTED** |

### 4.4 Authoritative Combined SQL & Triggers for Track A (`[PROPOSED CORRECTION]`)

```sql
-- ============================================================================
-- [DESIGN ONLY - NOT EXECUTED]
-- Track A (B08-01): Exact Claim-to-Audit Binding (Option A + Option B)
-- Verified in :memory: node:sqlite + inspectMigrationSqlSafety() -> []
-- ============================================================================

-- Optional supporting partial index on audit_logs (zero table rebuild / zero schema break)
CREATE INDEX IF NOT EXISTS idx_audit_logs_oauth_confirm_claim
  ON audit_logs(organization_id, action, created_at DESC)
  WHERE status = 'success' AND action IN ('account.connect_oauth_confirm', 'account.broker_oauth_confirm');

-- 1) Layer 1: Exact pending record + user + org + flow + live claim + single-emit enforcement on audit_logs
CREATE TRIGGER IF NOT EXISTS trg_audit_logs_oauth_confirm_requires_claim
BEFORE INSERT ON audit_logs
WHEN NEW.status = 'success'
  AND NEW.action IN ('account.connect_oauth_confirm', 'account.broker_oauth_confirm')
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_CONFIRM_INVALID_BINDING_CONTEXT')
  WHERE NEW.actor_user_id IS NULL
     OR json_valid(NEW.details_json) != 1
     OR json_type(NEW.details_json, '$.pendingTable') != 'text'
     OR json_type(NEW.details_json, '$.pendingId') != 'text'
     OR json_type(NEW.details_json, '$.claimId') != 'text'
     OR json_type(NEW.details_json, '$.commitEventId') != 'text'
     OR (NEW.action = 'account.connect_oauth_confirm'
         AND json_extract(NEW.details_json, '$.pendingTable') != 'cloudflare_oauth_pending')
     OR (NEW.action = 'account.broker_oauth_confirm'
         AND json_extract(NEW.details_json, '$.pendingTable') != 'broker_oauth_pending');

  SELECT RAISE(ABORT, 'AUDIT_CONFIRM_NO_ACTIVE_EXACT_CLAIM')
  WHERE (
    NEW.action = 'account.connect_oauth_confirm'
    AND NOT EXISTS (
      SELECT 1 FROM cloudflare_oauth_pending p
      WHERE p.id = json_extract(NEW.details_json, '$.pendingId')
        AND p.organization_id = NEW.organization_id
        AND p.user_id = NEW.actor_user_id
        AND p.claim_id = json_extract(NEW.details_json, '$.claimId')
        AND p.claimed_at IS NOT NULL
        AND p.claim_expires_at IS NOT NULL
        AND p.claim_expires_at > NEW.created_at
        AND p.expires_at > NEW.created_at
        AND p.consumed_at IS NULL
        AND p.quarantined_at IS NULL
        AND p.encrypted_access_token NOT IN ('[CONSUMED]', '[QUARANTINED]', '[REVOKED]')
    )
  ) OR (
    NEW.action = 'account.broker_oauth_confirm'
    AND NOT EXISTS (
      SELECT 1 FROM broker_oauth_pending p
      WHERE p.id = json_extract(NEW.details_json, '$.pendingId')
        AND p.organization_id = NEW.organization_id
        AND p.user_id = NEW.actor_user_id
        AND p.claim_id = json_extract(NEW.details_json, '$.claimId')
        AND p.claimed_at IS NOT NULL
        AND p.claim_expires_at IS NOT NULL
        AND p.claim_expires_at > NEW.created_at
        AND p.expires_at > NEW.created_at
        AND p.consumed_at IS NULL
        AND p.quarantined_at IS NULL
        AND p.encrypted_access_token NOT IN ('[CONSUMED]', '[QUARANTINED]', '[REVOKED]')
    )
  );

  SELECT RAISE(ABORT, 'AUDIT_CONFIRM_DUPLICATE_FOR_CLAIM')
  WHERE EXISTS (
    SELECT 1 FROM audit_logs a
    WHERE a.organization_id = NEW.organization_id
      AND a.action = NEW.action
      AND a.status = 'success'
      AND json_valid(a.details_json) = 1
      AND json_extract(a.details_json, '$.pendingId') = json_extract(NEW.details_json, '$.pendingId')
      AND json_extract(a.details_json, '$.claimId') = json_extract(NEW.details_json, '$.claimId')
  );
END;
```

- **Layer 2 Amendments Inside `trg_cf_oauth_pending_atomic_consume`, `trg_broker_oauth_pending_atomic_consume`, and `trg_oauth_confirm_commit_verifier_insert`:**
  1. `commit_manifest_json` adds `"claimId": :claimId` and `"commitEventId": :commitEventId` alongside `"auditLogId": :auditLogId`.
  2. `trg_cf_oauth_pending_atomic_consume` (`ATOMIC_COMMIT_AUDIT_MISSING` at `B.0.6:159-166`) and `trg_broker_oauth_pending_atomic_consume` (`B.0.6:279-286`) require `a.actor_user_id = OLD.user_id`, `a.status = 'success'`, `a.action` matching direct/broker, `json_extract(a.details_json, '$.pendingTable')`, `$.pendingId = OLD.id`, `$.claimId = OLD.claim_id`, and `$.commitEventId = json_extract(NEW.commit_manifest_json, '$.commitEventId')`.
  3. `trg_oauth_confirm_commit_verifier_insert` (`ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME` at `B.0.7:307-329`) requires the joined `[CONSUMED]` pending row and `audit_logs` row to match `NEW.pending_table`, `NEW.pending_id`, `NEW.claim_id`, `NEW.audit_log_id`, `a.actor_user_id = p.user_id`, `a.action`, `a.status = 'success'`, and `details_json` binding fields.

### 4.5 Track A Scenario Evaluation (`A01`–`A12`)

| ID | Scenario | `B.0.7` Trigger Behavior (Sufficient?) | `B.0.8` Corrected Behavior & Error / Outcome | Evidence Classification |
| :--- | :--- | :--- | :--- | :--- |
| **`A01`** | Same org, two pending records (`A` active claim, `B` no/stale claim); `B` attempts success audit | **FAIL (`Insufficient`):** `B.0.7` sees `A`'s claim in `organization_id` and accepts `B`'s audit row! | **REJECTED:** `details_json.pendingId = 'B'` misses `A`; `B` lacks live claim -> `AUDIT_CONFIRM_NO_ACTIVE_EXACT_CLAIM` (or `ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME`). | **Executed SQLite Proof** (`B.0.8` Run 1: `AUDIT_CONFIRM_NO_ACTIVE_EXACT_CLAIM`). Route/Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A02`** | Correct `pendingId`, wrong `claimId` | **FAIL (`Insufficient`):** `B.0.7` ignores `claimId` on `audit_logs` insert completely. | **REJECTED:** `p.claim_id = json_extract(details_json, '$.claimId')` fails -> `AUDIT_CONFIRM_NO_ACTIVE_EXACT_CLAIM`. | **Executed SQLite Proof** (`B.0.8` Run 1). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A03`** | Correct `claimId`, wrong `pendingId` | **FAIL (`Insufficient`):** `B.0.7` checks neither `pendingId` nor `claimId`. | **REJECTED:** `p.id = json_extract(details_json, '$.pendingId')` + `p.claim_id` pair mismatch -> `AUDIT_CONFIRM_NO_ACTIVE_EXACT_CLAIM`. | **Executed SQLite Proof** (`B.0.8` Run 1). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A04`** | Correct `pendingId` and `claimId`, wrong `organization_id` | Rejected only if target org has zero active claims; **FAILS** if target org has any unrelated active claim! | **REJECTED:** `p.organization_id = NEW.organization_id` fails deterministically -> `AUDIT_CONFIRM_NO_ACTIVE_EXACT_CLAIM`. | **Executed SQLite Proof** (`B.0.8` Run 1). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A05`** | Correct `organization_id` and `pendingId`, wrong `actor_user_id` | **FAIL (`Insufficient`):** `B.0.7` never checks `actor_user_id = p.user_id`. | **REJECTED:** `NEW.actor_user_id IS NULL` -> `INVALID_BINDING_CONTEXT`; wrong user (`u2 != u1`) -> `AUDIT_CONFIRM_NO_ACTIVE_EXACT_CLAIM`. | **Executed SQLite Proof** (`B.0.8` Run 1). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A06`** | Expired claim attempts success audit | **FAIL (`Insufficient`)** if another active claim exists in the org. | **REJECTED:** `p.claim_expires_at > NEW.created_at` fails -> `AUDIT_CONFIRM_NO_ACTIVE_EXACT_CLAIM`. | **Executed SQLite Proof** (`B.0.8` Run 1). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A07`** | Replaced claim attempts success audit (`claimA` replaced by `claimB`) | **FAIL (`Insufficient`):** `claimB` is active in org so `B.0.7` accepts `claimA`'s audit! | **REJECTED:** `p.claim_id` is `'claimB' != 'claimA'` -> `AUDIT_CONFIRM_NO_ACTIVE_EXACT_CLAIM`. | **Executed SQLite Proof** (`B.0.8` Run 2). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A08`** | Broker pending record attempts direct OAuth confirm audit | **FAIL (`Insufficient`)** if org also holds any active direct pending claim. | **REJECTED:** `'account.connect_oauth_confirm'` with `pendingTable = 'broker_oauth_pending'` fails `INVALID_BINDING_CONTEXT` AND `cloudflare_oauth_pending` lookup misses. | **Executed SQLite Proof** (`B.0.8` Run 1). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A09`** | Direct pending record attempts broker OAuth confirm audit | **FAIL (`Insufficient`)** if org also holds any active broker pending claim. | **REJECTED:** `'account.broker_oauth_confirm'` with `pendingTable = 'cloudflare_oauth_pending'` fails `INVALID_BINDING_CONTEXT` AND `broker_oauth_pending` lookup misses. | **Executed SQLite Proof** (`B.0.8` Run 1). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A10`** | Valid exact pending record, claim, org, user, and audit event | Accepted (but insecurely also accepted mismatches). | **ACCEPTED** (`1` row in `audit_logs` paired with `stmt_k` `[CONSUMED]` + `stmt_{k+1}` verifier -> `201`); duplicate confirm for same `claimId` rejected (`A10b`), orphan confirm without `stmt_k` rolled back by verifier. | **Executed SQLite Proof** (`B.0.8` Run 1 & Run 2). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A11`** | Ordinary non-confirmation audit event (`account.connect_oauth`, `canary.rollback`, etc.) | Preserved (`WHEN` excludes non-confirm actions). | **PRESERVED:** `WHEN NEW.action IN ('account.connect_oauth_confirm', 'account.broker_oauth_confirm')` does not fire; `selectAccounts = 0` (`accounts.ts:1973`) unaffected. | **Executed SQLite Proof** (`B.0.8` Run 1) + Source verified (`accounts.ts:1973`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`A12`** | Failed confirmation audit event (`status = 'failure'`, e.g. `accounts.ts:2350`) | Preserved (`WHEN NEW.status = 'success'`). | **PRESERVED:** `WHEN NEW.status = 'success'` does not fire; error logging (`accounts.ts:2350`) unaffected. | **Executed SQLite Proof** (`B.0.8` Run 1) + Source verified (`accounts.ts:2350`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |

---

## 5. Track B — Payload-Invalid Quarantine Trigger Coverage (`B08-02`)

### 5.1 Authoritative `B.0.7` Quarantine Guard Being Audited (`[VERIFIED FACT]`)

Exact `B.0.7:133-162` definition on `cloudflare_oauth_pending` (and symmetric copy on `broker_oauth_pending`):
```sql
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
```
**Exact Flaw (`B08-02`):** Because the trigger fires **only** when `NEW.quarantine_reason = 'PENDING_DECRYPT_FAILED'`, any `CLAIMED -> QUARANTINED` transition using `'PENDING_PAYLOAD_INVALID'` (or an arbitrary/empty `quarantine_reason`), or targeting an already consumed / already quarantined / expired record, completely bypasses the trigger! Simply adding `'PENDING_PAYLOAD_INVALID'` into that trigger without separating lifecycle semantics would conversely **break** valid pre-claim quarantine (`GET /pending` / Step 2 when `OLD.claim_id IS NULL` or previous claim expired)!

### 5.2 Lifecycle Distinction Analysis (`Cases B1`–`B7`) & 9 Required Trigger Checks

1. **`Case B1` — Pre-Claim Structural Quarantine (`PENDING -> QUARANTINED`):**
   - `OLD.consumed_at IS NULL AND OLD.quarantined_at IS NULL AND OLD.expires_at > NEW.quarantined_at`.
   - Permitted **without** an active claim (`OLD.claim_id IS NULL OR OLD.claim_expires_at <= NEW.quarantined_at`).
   - **Blocked** if an active live claim currently holds the row (`OLD.claim_id IS NOT NULL AND OLD.claim_expires_at > NEW.quarantined_at`), preserving `B.0.6` Track B Option 2 (`409 OAUTH_CONFIRM_IN_PROGRESS`).
2. **`Case B2` — Post-Claim Payload-Invalid Quarantine (`CLAIMED -> QUARANTINED`):**
   - Uses distinct DB `quarantine_reason = 'PENDING_POST_CLAIM_PAYLOAD_INVALID'` (while HTTP callers still receive standard `422 PENDING_OAUTH_PAYLOAD_INVALID`).
   - Database trigger mandates live exact claim (`OLD.claim_id IS NOT NULL AND OLD.claimed_at IS NOT NULL AND OLD.claim_expires_at > NEW.quarantined_at`), live record (`OLD.expires_at > NEW.quarantined_at`), `OLD.consumed_at IS NULL`, `OLD.quarantined_at IS NULL`, and scrubbed `NEW.claim_id IS NULL`; route SQL `WHERE` enforces `claim_id = :claimId AND claim_expires_at > :qNowIso AND expires_at > :qNowIso`.
3. **`Case B3` — Post-Claim Decrypt-Failure Quarantine (`CLAIMED -> QUARANTINED`):**
   - Uses `quarantine_reason = 'PENDING_DECRYPT_FAILED'`; preserves identical live-claim trigger & SQL `WHERE` protection.
4. **`Case B4` — Expired Claim (`CLAIMED -> PENDING` passive timeout):**
   - Caller A's `claim_expires_at <= :qNowIso` fails both SQL `WHERE claim_expires_at > :qNowIso` (`0` changes) AND trigger `OLD.claim_expires_at <= NEW.quarantined_at` (`QUARANTINE_POSTCLAIM_REQUIRES_LIVE_CLAIM`). Cannot masquerade as pre-claim because post-claim batch emits `'PENDING_POST_CLAIM_PAYLOAD_INVALID'`.
5. **`Case B5` — Replaced Claim (`claimA` expired, `claimB` acquired):**
   - Caller A's SQL `WHERE claim_id = :claimA` yields `0` changes without touching `claimB`; verifier (`expected_mode = 'quarantine', claim_id = :claimA`) confirms `claimB` is not `:claimA` and leaves `claimB` intact (`409 OAUTH_CONFIRM_LEASE_LOST`).
6. **`Case B6` — Invalid Reason or Terminal State Combination:**
   - Null, empty, or unlisted `quarantine_reason` hits `QUARANTINE_INVALID_REASON`.
   - Already consumed row (`OLD.consumed_at IS NOT NULL`) hits `QUARANTINE_ALREADY_CONSUMED`.
   - Already quarantined row (`OLD.quarantined_at IS NOT NULL`) trying to mutate `quarantined_at` or `quarantine_reason` hits `QUARANTINE_ALREADY_QUARANTINED`.
   - Expired row (`OLD.expires_at <= NEW.quarantined_at`) hits `QUARANTINE_EXPIRED_RECORD`.
7. **`Case B7` — Broker Parity (`broker_oauth_pending`):**
   - Identical `trg_broker_oauth_pending_quarantine_guard` trigger and SQL `WHERE` predicates, preserving `scope_grant_status = 'unknown_omitted'` (`0014:77` `CHECK`) instead of direct's `'unknown_unconfirmed'` + provenance columns.

#### Direct Answers to Section 4.3's 9 Trigger Verification Checks (`[VERIFIED FACT]` / `[PROPOSED CORRECTION]`)
- `PENDING_DECRYPT_FAILED` guarded? **Yes** (preserved + hardened for expired/consumed/quarantined rows).
- `PENDING_PAYLOAD_INVALID` (post-claim) guarded? **Yes** — via distinct DB reason `'PENDING_POST_CLAIM_PAYLOAD_INVALID'` requiring live claim, while pre-claim `'PENDING_PAYLOAD_INVALID'` is blocked on active claims.
- Pre-claim quarantine remains possible? **Yes** (`OLD.claim_id IS NULL OR OLD.claim_expires_at <= NEW.quarantined_at`).
- Post-claim quarantine requires a live claim? **Yes** (`OLD.claim_id IS NOT NULL AND OLD.claimed_at IS NOT NULL AND OLD.claim_expires_at > NEW.quarantined_at AND NEW.claim_id IS NULL`).
- Expired or replaced claim IDs cannot quarantine? **Yes** (`WHERE claim_id = :claimId AND claim_expires_at > :qNowIso` + `trg_*_quarantine_guard`).
- Claim ID alone insufficient without lease validity? **Yes** (`claim_expires_at > NEW.quarantined_at` enforced in both SQL `WHERE` and trigger).
- `expires_at` checked? **Yes** (`OLD.expires_at <= NEW.quarantined_at` -> `QUARANTINE_EXPIRED_RECORD`).
- `consumed_at` and existing quarantine state checked? **Yes** (`OLD.consumed_at IS NOT NULL` -> `QUARANTINE_ALREADY_CONSUMED`; `OLD.quarantined_at IS NOT NULL` -> `QUARANTINE_ALREADY_QUARANTINED`).
- Direct and broker implementations equivalent? **Yes** (symmetric triggers, symmetric `WHERE` guards, table-accurate `scope_grant_status` `CHECK`).

### 5.3 Authoritative Quarantine Guard Triggers (`[PROPOSED CORRECTION]`)

```sql
-- ============================================================================
-- [DESIGN ONLY - NOT EXECUTED]
-- Track B (B08-02): Unified Pre-Claim + Post-Claim Quarantine Triggers (Direct + Broker)
-- Verified in :memory: node:sqlite + inspectMigrationSqlSafety() -> []
-- ============================================================================

CREATE TRIGGER IF NOT EXISTS trg_cf_oauth_pending_quarantine_guard
BEFORE UPDATE ON cloudflare_oauth_pending
WHEN (OLD.quarantined_at IS NULL AND NEW.quarantined_at IS NOT NULL)
  OR (OLD.quarantined_at IS NOT NULL AND (
    NEW.quarantined_at IS NULL
    OR NEW.quarantined_at != OLD.quarantined_at
    OR COALESCE(NEW.quarantine_reason, '') != COALESCE(OLD.quarantine_reason, '')
  ))
BEGIN
  SELECT RAISE(ABORT, 'QUARANTINE_ALREADY_QUARANTINED')
  WHERE OLD.quarantined_at IS NOT NULL;

  SELECT RAISE(ABORT, 'QUARANTINE_ALREADY_CONSUMED')
  WHERE OLD.consumed_at IS NOT NULL;

  SELECT RAISE(ABORT, 'QUARANTINE_EXPIRED_RECORD')
  WHERE OLD.expires_at <= NEW.quarantined_at;

  SELECT RAISE(ABORT, 'QUARANTINE_INVALID_REASON')
  WHERE NEW.quarantine_reason IS NULL
     OR NEW.quarantine_reason NOT IN (
       'PENDING_PAYLOAD_INVALID',
       'PENDING_POST_CLAIM_PAYLOAD_INVALID',
       'PENDING_DECRYPT_FAILED'
     );

  -- Pre-claim quarantine MUST NEVER overwrite an active CLAIMED lease
  SELECT RAISE(ABORT, 'QUARANTINE_PRECLAIM_BLOCKED_BY_LIVE_CLAIM')
  WHERE NEW.quarantine_reason = 'PENDING_PAYLOAD_INVALID'
    AND OLD.claim_id IS NOT NULL
    AND OLD.claim_expires_at IS NOT NULL
    AND OLD.claim_expires_at > NEW.quarantined_at;

  -- Post-claim quarantine MUST hold an unexpired live claim and scrub claim_id
  SELECT RAISE(ABORT, 'QUARANTINE_POSTCLAIM_REQUIRES_LIVE_CLAIM')
  WHERE NEW.quarantine_reason IN ('PENDING_POST_CLAIM_PAYLOAD_INVALID', 'PENDING_DECRYPT_FAILED')
    AND (
      OLD.claim_id IS NULL
      OR OLD.claimed_at IS NULL
      OR OLD.claim_expires_at IS NULL
      OR OLD.claim_expires_at <= NEW.quarantined_at
      OR NEW.claim_id IS NOT NULL
    );
END;

-- Symmetric broker guard: identical BEGIN...END body on broker_oauth_pending
CREATE TRIGGER IF NOT EXISTS trg_broker_oauth_pending_quarantine_guard
BEFORE UPDATE ON broker_oauth_pending
WHEN (OLD.quarantined_at IS NULL AND NEW.quarantined_at IS NOT NULL)
  OR (OLD.quarantined_at IS NOT NULL AND (
    NEW.quarantined_at IS NULL
    OR NEW.quarantined_at != OLD.quarantined_at
    OR COALESCE(NEW.quarantine_reason, '') != COALESCE(OLD.quarantine_reason, '')
  ))
BEGIN
  SELECT RAISE(ABORT, 'QUARANTINE_ALREADY_QUARANTINED')
  WHERE OLD.quarantined_at IS NOT NULL;

  SELECT RAISE(ABORT, 'QUARANTINE_ALREADY_CONSUMED')
  WHERE OLD.consumed_at IS NOT NULL;

  SELECT RAISE(ABORT, 'QUARANTINE_EXPIRED_RECORD')
  WHERE OLD.expires_at <= NEW.quarantined_at;

  SELECT RAISE(ABORT, 'QUARANTINE_INVALID_REASON')
  WHERE NEW.quarantine_reason IS NULL
     OR NEW.quarantine_reason NOT IN (
       'PENDING_PAYLOAD_INVALID',
       'PENDING_POST_CLAIM_PAYLOAD_INVALID',
       'PENDING_DECRYPT_FAILED'
     );

  SELECT RAISE(ABORT, 'QUARANTINE_PRECLAIM_BLOCKED_BY_LIVE_CLAIM')
  WHERE NEW.quarantine_reason = 'PENDING_PAYLOAD_INVALID'
    AND OLD.claim_id IS NOT NULL
    AND OLD.claim_expires_at IS NOT NULL
    AND OLD.claim_expires_at > NEW.quarantined_at;

  SELECT RAISE(ABORT, 'QUARANTINE_POSTCLAIM_REQUIRES_LIVE_CLAIM')
  WHERE NEW.quarantine_reason IN ('PENDING_POST_CLAIM_PAYLOAD_INVALID', 'PENDING_DECRYPT_FAILED')
    AND (
      OLD.claim_id IS NULL
      OR OLD.claimed_at IS NULL
      OR OLD.claim_expires_at IS NULL
      OR OLD.claim_expires_at <= NEW.quarantined_at
      OR NEW.claim_id IS NOT NULL
    );
END;
```
*(Note: Migration 0039 Step 4 populates historical `PENDING_INVALID_*` quarantine reasons via `INSERT INTO cloudflare_oauth_pending_new ...` **before** Step 9 installs these `BEFORE UPDATE` triggers, so backfill is unaffected; if diagnostics ever invoke `UPDATE` with granular `'PENDING_INVALID_*'` reasons during future pre-claim runs, either map them cleanly to `'PENDING_PAYLOAD_INVALID'` on runtime `UPDATE` or include them in the pre-claim allowlist alongside `'PENDING_PAYLOAD_INVALID'`.)*

### 5.4 Track B Lifecycle & Scenario Evaluation (`B01`–`B12`)

| ID | Scenario | `B.0.7` Trigger Coverage | `B.0.8` Behavior & Result | Evidence Classification |
| :--- | :--- | :--- | :--- | :--- |
| **`B01`** | `PENDING` + malformed payload + no claim | Permitted (`B.0.7` did not fire for non-decrypt). | **PERMITTED:** `'PENDING_PAYLOAD_INVALID'` on unclaimed/expired-claim live row commits cleanly (`changes = 1`), blocked only if an active claim exists. | **Executed SQLite Proof** (`B.0.8` Run 1: `changes: 1`). Route Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B02`** | `CLAIMED` + valid live claim + payload invalid | **Unprotected** at DB trigger level. | **PERMITTED (strictly guarded):** `'PENDING_POST_CLAIM_PAYLOAD_INVALID'` requires live `claim_id`, `claim_expires_at > :qNowIso`, `expires_at > :qNowIso`; commits `changes: 1` (`422 PENDING_OAUTH_PAYLOAD_INVALID`). | **Executed SQLite Proof** (`B.0.8` Run 1: `changes: 1`). Route Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B03`** | `CLAIMED` + valid live claim + decrypt failure | Guarded (`PENDING_DECRYPT_FAILED`). | **PERMITTED (strictly guarded):** Same live-claim guard on `'PENDING_DECRYPT_FAILED'` (`422 PENDING_OAUTH_DECRYPT_FAILED`). | **Executed SQLite Proof** (`B.0.7` Run 1 + `B.0.8` trigger rules). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B04`** | `CLAIMED` + expired claim + payload invalid | **VULNERABLE** if `WHERE` omitted `claim_expires_at > :qNowIso`. | **REJECTED:** SQL `WHERE` (`0` changes) AND trigger `QUARANTINE_POSTCLAIM_REQUIRES_LIVE_CLAIM`. | **Executed SQLite Proof** (`B.0.8` Run 1: `QUARANTINE_POSTCLAIM_REQUIRES_LIVE_CLAIM`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B05`** | `CLAIMED` + replaced claim + payload invalid | **VULNERABLE** if `WHERE` omitted `claim_id` check while `claimB` active. | **REJECTED:** Caller A `WHERE claim_id = :claimA` yields `0` changes; Caller B's lease preserved (`409 OAUTH_CONFIRM_LEASE_LOST`). | **Executed SQLite Proof** (`B.0.8` Run 1: `changes: 0`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B06`** | `CLAIMED` + expired record (`expires_at <= :qNowIso`) | **VULNERABLE** for payload-invalid (`B.0.7` only checked decrypt-failed). | **REJECTED:** `WHERE expires_at > :qNowIso` (`0` changes) AND trigger `QUARANTINE_EXPIRED_RECORD`. | **Executed SQLite Proof** (`B.0.8` Run 1: `QUARANTINE_EXPIRED_RECORD`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B07`** | Already consumed record | **Uncovered** in `B.0.7` (`WHEN OLD.consumed_at` absent). | **REJECTED:** `WHERE consumed_at IS NULL` (`0` changes) AND trigger `QUARANTINE_ALREADY_CONSUMED`. | **Executed SQLite Proof** (`B.0.8` Run 2: `QUARANTINE_ALREADY_CONSUMED`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B08`** | Already quarantined record (duplicate transition) | **Uncovered** if second update changes `quarantined_at`/`reason`. | **REJECTED:** `WHERE quarantined_at IS NULL` (`0` changes) AND trigger `QUARANTINE_ALREADY_QUARANTINED`. | **Executed SQLite Proof** (`B.0.8` Run 1: `QUARANTINE_ALREADY_QUARANTINED`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B09`** | Invalid quarantine reason (`NULL`, empty, `'MADE_UP_REASON'`) | **Uncovered** in `B.0.7`. | **REJECTED:** Trigger `QUARANTINE_INVALID_REASON` aborts unconditionally. | **Executed SQLite Proof** (`B.0.8` Run 1: `QUARANTINE_INVALID_REASON`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B10`** | Direct OAuth payload-invalid quarantine (`cloudflare_oauth_pending`) | Trigger gap on post-claim. | **CORRECT BEHAVIOR:** Pre-claim `'PENDING_PAYLOAD_INVALID'` and post-claim `'PENDING_POST_CLAIM_PAYLOAD_INVALID'` both strictly fenced; `scope_grant_status = 'unknown_unconfirmed'` + provenance fields. | **Executed SQLite Proof** (`B.0.8` Run 1). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B11`** | Broker OAuth payload-invalid quarantine (`broker_oauth_pending`) | Trigger gap on post-claim. | **EQUIVALENT BEHAVIOR:** Identical triggers & `WHERE` guards on `broker_oauth_pending` with `scope_grant_status = 'unknown_omitted'` (`0014:77` `CHECK`). | **Executed SQLite Proof** (`B.0.8` Run 1: `changes: 1`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |
| **`B12`** | Caller A resumes after Caller B acquires replacement claim (`claimB2`) | Relying solely on `WHERE claim_id`. | **REJECTED:** Caller A's fenced batch (`WHERE claim_id = 'claimB' AND claim_expires_at > :qNowIso`) yields `0` writes and returns `409 OAUTH_CONFIRM_LEASE_LOST`; `claimB2` untouched. | **Executed SQLite Proof** (`B.0.8` Run 1: `changes: 0`). Vitest **`PROPOSED_NOT_IMPLEMENTED`**. |

---

## 6. Track C — Cross-Track Consistency

`[VERIFIED FACT]` & `[PROPOSED CORRECTION]` Verified preservation of every `B.0.5`–`B.0.7` architectural pillar under `B.0.8` refinements:

1. **Preserved Architecture:**
   - `B.0.5` claim-lease-commit architecture (`PENDING -> CLAIMED -> CONSUMED`), `B.0.6` DB-enforced commit integrity (`last_oauth_claim_id`, `commit_manifest_json`, `oauth_confirm_commit_verifier`), and `B.0.7` lease/expiry predicates (`claim_expires_at > :nowIso`, `expires_at > :nowIso`) and quarantine lifecycle remain completely intact.
   - `B.0.7`'s **7** encryption `PairVerificationClassification` states (`4` qualifying + `3` blocking), **17 D1 tables / 28 ciphertext-IV pairs**, and **2 transient KV prefixes** (`mfa_pending:${userId}`, `oauth_exchange:${sha256Hex}`) remain untouched.
   - Direct OAuth vs. Broker OAuth isolation (`cloudflare_oauth_pending` + `'account.connect_oauth_confirm'` + `'unknown_unconfirmed'` vs. `broker_oauth_pending` + `'account.broker_oauth_confirm'` + `'unknown_omitted'`) is **strengthened** by Track A's flow-matching checks (`A08`/`A09`) and Track B's symmetric quarantine triggers (`B10`/`B11`).
2. **Negative Safety Verification:**
   - Cross-record authorization (`A01`–`A03`), cross-organization authorization (`A04`), wrong-user ownership (`A05`), stale-claim quarantine (`B04`, `B05`, `B12`), audit-log without matching terminal transition (post-consume or inside verifier batches), and invalid quarantine reasons (`B09`) are all blocked at the D1/SQLite trigger layer.
   - Legitimate pre-claim quarantine (`B01`), failed confirm audit logs (`A12`: `status = 'failure'`), ordinary non-confirmation audit logs (`A11`: `account.connect_oauth` for `selectAccounts = 0`, etc.), and `audit_logs` schema (no column additions/drops/rebuilds; only additive `idx_audit_logs_oauth_confirm_claim` partial index) are **100% preserved**.
   - Existing tenant isolation (`organization_id` + `user_id` scoping) is strengthened, never weakened.

---

## 7. Test Evidence Matrices

### 7.1 Track A Matrix (`12` Tests: `A01`–`A12`)

| Test ID | Scenario | Status | Basis (Non-Inflating) |
| :--- | :--- | :--- | :--- |
| `A01` | Same org, two pending records; `B` attempts success audit borrowing `A`'s active claim | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `A02` | Correct `pendingId`, wrong `claimId` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `A03` | Correct `claimId`, wrong `pendingId` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `A04` | Correct `pendingId` and `claimId`, wrong `organization_id` | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `A05` | Correct `organization_id` and `pendingId`, wrong user ownership (`actor_user_id`) | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `A06` | Expired claim attempts success audit | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `A07` | Replaced claim attempts success audit | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 2. |
| `A08` | Broker pending record attempts direct OAuth confirm audit | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `A09` | Direct pending record attempts broker OAuth confirm audit | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `A10` | Valid exact pending record, claim, org, user, and audit event | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger & rollback proof executed in `B.0.8` Runs 1–2. |
| `A11` | Ordinary non-confirmation audit event preserved | **`PROPOSED_NOT_IMPLEMENTED`** | Pre-0039 `selectAccounts=0` tests exist; `0039` trigger regression test not implemented; SQLite proof in `B.0.8` Run 1. |
| `A12` | Failed confirmation audit event preserved | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/` for `0039`; SQLite trigger proof executed in `B.0.8` Run 1. |

**Track A Counts Reconciled:** `Total = 12` | `Executed = 0` (`EXECUTED_PASS = 0`, `EXECUTED_FAIL = 0`, `SOURCE_EXISTS_NOT_EXECUTED = 0`, `PROPOSED_NOT_IMPLEMENTED = 12`, `BLOCKED = 0`, `NOT_APPLICABLE = 0`; `0+0+0+12+0+0 = 12`).

### 7.2 Track B Matrix (`12` Tests: `B01`–`B12`)

| Test ID | Scenario | Status | Basis (Non-Inflating) |
| :--- | :--- | :--- | :--- |
| `B01` | `PENDING` + malformed payload + no claim -> pre-claim quarantine permitted | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `B02` | `CLAIMED` + valid live claim + payload invalid -> post-claim quarantine permitted | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `B03` | `CLAIMED` + valid live claim + decrypt failure -> quarantine permitted | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite proof executed in `B.0.7` Run 1. |
| `B04` | `CLAIMED` + expired claim + payload invalid -> rejected | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `B05` | `CLAIMED` + replaced claim + payload invalid -> rejected | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `B06` | `CLAIMED` + expired record (`expires_at <= now`) -> rejected | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `B07` | Already consumed record -> rejected | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 2. |
| `B08` | Already quarantined record -> duplicate transition rejected | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `B09` | Invalid quarantine reason -> rejected | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `B10` | Direct OAuth payload-invalid quarantine (`cloudflare_oauth_pending`) | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `B11` | Broker OAuth payload-invalid quarantine (`broker_oauth_pending`) | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |
| `B12` | Caller A resumes after Caller B acquires replacement claim -> Caller A rejected | **`PROPOSED_NOT_IMPLEMENTED`** | Not in `tests/`; SQLite trigger proof executed in `B.0.8` Run 1. |

**Track B Counts Reconciled:** `Total = 12` | `Executed = 0` (`EXECUTED_PASS = 0`, `EXECUTED_FAIL = 0`, `SOURCE_EXISTS_NOT_EXECUTED = 0`, `PROPOSED_NOT_IMPLEMENTED = 12`, `BLOCKED = 0`, `NOT_APPLICABLE = 0`; `0+0+0+12+0+0 = 12`).

**Combined `B.0.8` Summary (`A01`–`A12` + `B01`–`B12`):** `Total = 24`, `Executed = 0`, `EXECUTED_PASS = 0`, `EXECUTED_FAIL = 0`, `SOURCE_EXISTS_NOT_EXECUTED = 0`, `PROPOSED_NOT_IMPLEMENTED = 24`, `BLOCKED = 0`, `NOT_APPLICABLE = 0`. *(Prior `B.0.6`/`B.0.7` 34-test baseline `TC-A-01..10`, `TC-B-01..09`, `TC-ENC-01..15` likewise remains `0/34` implemented/executed.)*

---

## 8. Outstanding Security Risks

1. **Unimplemented Controls (`[VERIFIED FACT]`):** Migration `0039` and application TypeScript refactors (`accounts.ts`, `broker.ts`, `encryption-rotation.ts`, `auth-cleanup.ts`) are not yet written or applied; production/staging code still runs pre-0039 behavior (`listRowsSafe`, no claim leases, post-batch `recordAuditLog()` without pending/claim binding).
2. **SQLite/D1 Omitted-Statement Boundary (`[VERIFIED FACT]`):** SQLite triggers run only on executed DML statements. If a hypothetical buggy route inserted `audit_logs` referencing an *idle active* `(pendingId, claimId)` and **omitted both** `stmt_k` (`UPDATE pending`) **and** `stmt_{k+1}` (`INSERT INTO oauth_confirm_commit_verifier`), SQLite cannot fire on the absent trailing statements. Mandatory shared batch builders (`buildDirectConfirmBatch()`, `buildBrokerConfirmBatch()`, `buildPendingQuarantineBatch()`) + unit/integration test enforcement remain essential.
3. **Remote D1 Production Execution Unverified (`[UNVERIFIED ASSUMPTION]`):** Remote Cloudflare D1 latency/subrequest overhead for `json_extract` triggers and partial indexes under production load has not been tested.
4. **Workspace `.git` Absence & Side-Finding (`[VERIFIED FACT]`):** `.git` is absent in `/app/applet`; `src/worker/services/sites-apps-service.ts:1684` (`encrypted_secret` vs. `encrypted_secret_key`) remains out-of-scope for follow-up.

---

## 9. Required Implementation Conditions

1. **Authoritative Design Chain:** Implement Migration `0039` and Phase 1F-B TypeScript strictly against `B.0.4` -> `B.0.5` -> `B.0.6` -> `B.0.7` -> **`B.0.8`**, using `B.0.8` Sections 4–5 for `trg_audit_logs_oauth_confirm_requires_claim`, `idx_audit_logs_oauth_confirm_claim`, `trg_*_oauth_pending_atomic_consume`, `trg_oauth_confirm_commit_verifier_insert`, and unified pre-claim / post-claim `trg_*_oauth_pending_quarantine_guard` triggers.
2. **Audit Binding in Batch Builders Only:** Remove post-batch success `recordAuditLog()` calls in `accounts.ts:2423` and `broker.ts:1862`; emit confirmation success audit logs exclusively inside `buildDirectConfirmBatch()` / `buildBrokerConfirmBatch()` with non-secret `details_json` fields `{ pendingTable, pendingId, claimId, commitEventId }`.
3. **Full Test & Safety Gate:** Verify `inspectMigrationSqlSafety()` returns `[]`, `verifyLocalDatabaseIntegrity()` passes, and all `34` (`B.0.6`/`B.0.7`) + `24` (`B.0.8`) Vitest tests plus existing regressions pass prior to staging/production rollout.

---

## 10. Final Verdict

| Track | Verdict | Resolution Status |
| :--- | :--- | :--- |
| **Track A — Exact Audit-Log Claim Binding (`B08-01`)** | **CONDITIONAL PASS** | Exact binding design (`Option A + Option B`) verified in `:memory:` SQLite across `A01`–`A12`; awaiting Migration `0039`, TypeScript refactor, and Vitest execution. |
| **Track B — Payload-Invalid Quarantine Trigger Coverage (`B08-02`)** | **CONDITIONAL PASS** | Disjoint pre-claim (`'PENDING_PAYLOAD_INVALID'`) vs. post-claim (`'PENDING_POST_CLAIM_PAYLOAD_INVALID'` / `'PENDING_DECRYPT_FAILED'`) trigger guards verified across `B01`–`B12`; awaiting implementation & tests. |
| **Track C — Cross-Track Consistency** | **CONDITIONAL PASS** | Preserves all `B.0.5`–`B.0.7` invariants, `17/28` encryption tables/pairs, `2` KV prefixes, `7` pair states, and tenant/flow isolation cleanly. |

### Overall Verdict

**`CONDITIONAL PASS`**

*Both `B08-01` and `B08-02` are fully resolved at the design level with zero remaining security ambiguity; implementation of Migration `0039`, TypeScript batch builders/routes, full Vitest acceptance test execution (`A01`–`A12`, `B01`–`B12`, `TC-A-*`, `TC-B-*`, `TC-ENC-*`), and remote D1 staging validation remain outstanding.*

---

## 11. Files Inspected

- `PHASE_1F_B0_7_FINAL_CLARIFICATION_AUDIT.md` (baseline under audit)
- `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md`
- `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md` (lines 120–285)
- `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md` (lines 650–920)
- `PHASE_1F_B0_2_MIGRATION_0039_FINAL_DESIGN_AUDIT.md` (`oauth_reconciliation_issues`)
- `migrations/0001_initial.sql` (`audit_logs` lines 338–351), `0013_platform_integrations.sql`, `0014_central_broker_integration.sql`, `0018_phase1_reliability_and_reconciliation.sql`, `0038_cloudflare_oauth_permissions.sql`
- `src/worker/security.ts` (`SENSITIVE_AUDIT_KEY_RE`, `sanitizeAuditDetails`, `recordAuditLog`, lines 1475–1577)
- `src/worker/routes/accounts.ts` (lines 1950–2000, 2075–2450)
- `src/worker/routes/broker.ts` (lines 1635–1877)
- `scripts/migrate-d1.ts` (`inspectMigrationSqlSafety`)

---

## 12. Files Created and Modified

- **Created:** `PHASE_1F_B0_8_FINAL_TARGETED_SECURITY_AUDIT.md` *(this audit report only)*
- **Modified:** **None** *(zero source, test, migration `0001`–`0038`, configuration, or `B.0`–`B.0.7` report files modified).*

---

## 13. Explicit Non-Implementation Declaration

This task was executed strictly as a **read-only security clarification audit**:
- Migration `0039` was **NOT** created or executed.
- No existing migrations (`0001`–`0038`), source files (`src/`), test files (`tests/`), configs, or `B.0`–`B.0.7` reports were modified.
- No local, staging, or production D1, KV, R2, secrets, or Cloudflare deployments were altered.
- `.git` metadata does not exist in `/app/applet`; no Git operations were executed.
