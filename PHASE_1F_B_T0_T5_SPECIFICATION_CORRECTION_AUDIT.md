# ClareOS Phase 1F-B — T0–T5 Specification Correction Audit

**Document Status:** Strictly Read-Only Technical Correction Addendum — **Audit & Design Correction Only (`0` Code Changes Applied)**  
**Audited Specification:** `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` *(preserved completely unmodified)*  
**Authoritative Design Chain:** `B.0.4` → `B.0.5` → `B.0.6` → `B.0.7` → `B.0.8` + `GA-01`–`GA-10` *(Strategy B Controlled Maintenance Transition)*  
**Certified Pre-`T0` Baseline:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/` (`462` tracked files, `38` migrations)  
**Deliverable Scope:** Sole new file created in this audit (`PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md`).  
**Execution & Mutation Guard:** Zero application source files, tests, migrations (`0001`–`0038`), scripts, `wrangler.toml`, `package.json`, `.data/`, or prior reports (including `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md`) were modified. Zero commands ran Vitest, TypeScript, builds, migrations, SQL, or deployments. `ClareOS/auth` and `ClareOS/api` were not accessed.

---

## Epistemic Status Legend

- **`[EXISTING]`** — Directly observed and line-verified on disk in `/app/applet`.
- **`[PROPOSED]`** — Architecture, SQL, trigger, TypeScript interface, queue, or CLI recovery specification proposed for `Gate B1` implementation (**not yet written to source or migrations**).
- **`[PROPOSED_NOT_IMPLEMENTED]`** — Acceptance or failure-injection test requirement specified for `T5` with **`0` implementation files and `0` executions** on disk today.
- **`[UNVERIFIED]`** — Live runtime behavior requiring `Gate B2` remote Cloudflare staging validation (e.g., remote D1 `/query` HTTP latency, Cloudflare Queues delivery behavior under maintenance/D1 locks, live trigger `json_each()` CPU cost).

---

## 1. Executive Summary and Verdict

### 1.1 Verdict: **`READY FOR IMPLEMENTATION SPECIFICATION APPROVAL — CONDITIONAL ON INCORPORATING §8 CORRECTIONS`**

The underlying ClareOS Phase 1F-B architecture (`B.0.4`–`B.0.8` + `GA-01`–`GA-10`) is sound, cohesive, and accurately anchored to the verified 38-migration repository baseline. However, four technical defects identified in `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` would create real correctness, data-integrity, or operational hazards if implemented verbatim without amendment:

| Finding | Defect in `T0_T5_IMPLEMENTATION_SPECIFICATION.md` | Severity | Required Resolution Summarized |
| :--- | :--- | :---: | :--- |
| **Track A** | Cited `RAISE(IGNORE)` (`:216, :421, :432`) as producing clean `409 OAUTH_CONFIRM_LEASE_LOST` exits without stating that `RAISE(IGNORE)` **never rolls back prior batch statements (`0..k-1`)**, and inherited `B.0.7`'s `claim_id IS NULL` loophole on `'consume'` mode. | **High** | Enforce `RAISE(ABORT)` on every partial-write / invariant breach + close `NEW.claim_id IS NULL` check in `'consume'` mode; enforce identical `<claimFence>` + `last_oauth_claim_id` on every statement `0..k-1`; assert `totalPriorChanges === 0` in TS before mapping `consumeChanges === 0` to `409` (else throw `500`). |
| **Track B** | Specified `RemoteD1HttpAdapter implements D1DatabaseLike` (`:66, :144, :483`) supporting `batch(statements)` via sequential `/query` HTTP POSTs, falsely equating auto-committed HTTP calls with transactional D1 `batch()`. | **High** | Split into two compile-time disjoint interfaces: `TransactionalD1Database` (Worker `env.DB` / `LocalD1Database` with atomic `batch()`) vs. `RemoteReconciliationDatabase` (Step 10/11 CLI only, **no `.batch()` method**); enforce deterministic write ordering, idempotency, cursor-last commits, absolute metric updates, and failure-injection tests. |
| **Track C** | Instructed Cloudflare Queues workers to call `msg.retry({ delaySeconds: 60 })` indefinitely during maintenance (`:134, :431, :484`), which exhausts `max_retries = 3` (`wrangler.toml:41`, `~3 min`) and dead-letters or drops deployment jobs during realistic `5–20+ min` maintenance windows. | **High** | Keep `msg.defer({ delaySeconds: 60 })` in `LocalQueue`; in Cloudflare Queues under maintenance, **durably park** jobs into existing `deployment_outbox` (`status = 'pending'`) + `deployments` (`queue_status = 'queued'`) **before calling `msg.ack()`** (falling back to `msg.retry({ delaySeconds: 60 })` only if D1 itself is transiently locked during DDL), then replay via `recoverPendingDeploymentOutbox()` after un-gate — **zero `wrangler.toml` queue edits needed**. |
| **Track D** | Grouped Step 10 reconciler closely with Step 11 "read-only" checks (`:64, :145, :345`) without an explicit non-transactional database-writing classification table and stop-gate rules. | **Medium** | Formally reclassify Step 10 as **`Controlled, resumable, non-transactional-across-HTTP reconciliation`**; specify exact mutable vs. strictly read-only/excluded tables & columns, secret exclusion, crash recovery, Step 11 independent audit, and hard operator stop conditions. |

**Bottom Line:** Once the exact Section 8 clauses are adopted alongside `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` (either by incorporation or binding addendum), the specification is **`READY FOR IMPLEMENTATION SPECIFICATION APPROVAL`** targeting **`Gate B1`**.

---

## 2. Track A Findings and Corrected Transaction Invariants

### 2.1 Verified SQLite / D1 Semantics (`[EXISTING]` + `[STATIC DESIGN ANALYSIS]`)

1. **Exact SQLite `RAISE(...)` Behavior:**
   - **`RAISE(IGNORE)`:** Terminates only the remainder of the active trigger program and skips executing the remainder of the current single row/statement (e.g., on `BEFORE INSERT`, the `INSERT INTO oauth_confirm_commit_verifier` is skipped). **It returns success (`SQLITE_OK`) and NEVER rolls back earlier statements `0..k-1` inside a transaction or `batch()`.**
   - **`RAISE(ABORT, 'msg')`:** Aborts the current SQL statement, undoes any partial changes made by that statement, and returns an error to the caller. Inside `LocalD1Database.batch()` (`src/runtime/d1-sqlite.ts:192-215`, which runs `BEGIN IMMEDIATE ... COMMIT` and calls `ROLLBACK` strictly inside `catch (err)`) and Cloudflare Worker `env.DB.batch()`, this causes **full transaction rollback** across statements `0..k`.
   - **`RAISE(ROLLBACK, 'msg')`:** Immediately rolls back the entire SQLite transaction and raises an error; compatible with `RAISE(ABORT)` inside an active `BEGIN`, though `RAISE(ABORT)` is already the codebase standard across `migrations/` and `B.0.6`–`B.0.8` triggers.
   - **`RAISE(FAIL, 'msg')`:** Stops processing further rows of the current statement without undoing earlier row writes within that statement or prior statements unless rolled back externally — **unsafe** and prohibited here.
2. **Verified `LocalD1Database.batch()` Contract (`src/runtime/d1-sqlite.ts:192-215` `[EXISTING]`):**
   - Wraps statements in `BEGIN IMMEDIATE` / `COMMIT` and runs `ROLLBACK` **only on thrown SQLite errors (`catch`)**.
   - **Never** rolls back on `meta.changes === 0` or on `RAISE(IGNORE)`.
3. **Specific Gaps Found in `T0_T5_IMPLEMENTATION_SPECIFICATION.md` & `B.0.7` Trigger Draft:**
   - **`T0_T5_IMPLEMENTATION_SPECIFICATION.md:216, 421, 432`:** States that `consumeChanges === 0` means `RAISE(IGNORE)` exited on an expired/stolen lease and maps directly to `409 OAUTH_CONFIRM_LEASE_LOST`. That assumption is **only safe if statements `0..k-1` mutated `0` rows**. If any prior statement in `0..k-1` omitted `<claimFence>` or used an inconsistent timestamp, `RAISE(IGNORE)` would exit cleanly and **commit those partial writes**!
   - **`PHASE_1F_B0_7_FINAL_CLARIFICATION_AUDIT.md:259-299, 332-357` (`claim_id IS NULL` loophole):** `B.0.7` made `oauth_confirm_commit_verifier.claim_id` nullable so `expected_mode = 'quarantine'` could support pre-claim quarantine (`claim_id = NULL`), and added `AND NEW.claim_id IS NOT NULL` to `ATOMIC_COMMIT_PARTIAL_ACCOUNT/CONN/LINK_WITHOUT_CONSUME` and `ATOMIC_COMMIT_TERMINAL_PENDING_TRANSITION_FAILED`. Consequently, if a buggy `'consume'` caller ever inserted `expected_mode = 'consume'` with `claim_id = NULL`, all four guards would silently skip and `SELECT RAISE(IGNORE)` would allow partial writes to commit!

### 2.2 Corrected Transaction, Trigger & Application Invariants (`[PROPOSED]`)

1. **Tightened Verifier Trigger (`trg_oauth_confirm_commit_verifier_insert`):**
   - **Rule A1 (Forbid Null `claim_id` in `'consume'` Mode):** Add as the **first** check inside `trg_oauth_confirm_commit_verifier_insert`:
     ```sql
     SELECT RAISE(ABORT, 'ATOMIC_COMMIT_CLAIM_ID_REQUIRED')
     WHERE NEW.expected_mode = 'consume'
       AND (NEW.claim_id IS NULL OR LENGTH(TRIM(NEW.claim_id)) = 0);
     ```
   - **Rule A2 (`RAISE(ABORT)` on All Invariant Violations):** Every partial-mutation, orphan-audit, missing-terminal-consume, and missing-terminal-quarantine check **must** execute `SELECT RAISE(ABORT, '<ERROR_CODE>')` so `DB.batch()` rolls back `100%` of statements `0..k`.
   - **Rule A3 (Exact Bounded Condition for `RAISE(IGNORE)` Exit):** The trailing `SELECT RAISE(IGNORE);` on `oauth_confirm_commit_verifier` (`B.0.7:409`) is reached **only** when zero invariant checks tripped, which occurs solely in three cases:
     1. Valid atomic `'consume'` commit (pending row has `consumed_at = NEW.commit_now_iso`, `quarantined_at IS NULL`, `encrypted_access_token = '[CONSUMED]'`, `claim_id IS NULL`, and matching `commit_manifest_json.$.auditLogId = NEW.audit_log_id`).
     2. Valid atomic `'quarantine'` commit (pending row has `quarantined_at = NEW.commit_now_iso`, `consumed_at = NEW.commit_now_iso`, `encrypted_access_token = '[QUARANTINED]'`, `claim_id IS NULL`).
     3. Genuine `B6-a`/`B6-b` zero-mutation lease-loss no-op: **every** prior statement `0..k-1` wrote `0` rows (`0` rows stamped `last_oauth_claim_id = NEW.claim_id`, `0` `audit_logs` row with `id = NEW.audit_log_id`, `0` `oauth_reconciliation_issues` row at `NEW.commit_now_iso`, `0` `stmt_k` terminal update), AND the pending row is no longer held by live `(claim_id = NEW.claim_id AND claim_expires_at > NEW.commit_now_iso AND expires_at > NEW.commit_now_iso AND consumed_at IS NULL AND quarantined_at IS NULL)`.
2. **Mandatory Single-Snapshot `<claimFence>` & `last_oauth_claim_id` Stamping (`0..k-1`):**
   - Both `buildDirectConfirmBatch()` (`cloudflare_oauth_pending`) and `buildBrokerConfirmBatch()` (`broker_oauth_pending`) **must**:
     - Sample `const commitNowIso = new Date().toISOString()` **once** per batch construction.
     - Pass that exact `commitNowIso` into **every** `<directClaimFence>` / `<brokerClaimFence + activeBrokerFence>` predicate in statements `0..k-1` and `stmt_k`.
     - Stamp `last_oauth_claim_id = :claimId` on **every** mutated `cloudflare_oauth_connections`, `cloudflare_accounts`, and `cloudflare_oauth_connection_accounts` row (`stmts 0..k-2`) — never leaving any mutated target row unmarked, because the verifier's `PARTIAL_*` checks inspect `last_oauth_claim_id = NEW.claim_id`.
3. **Mandatory TypeScript Post-Batch Verification Before `409 OAUTH_CONFIRM_LEASE_LOST` Mapping (`[PROPOSED]`):**
   - `executeConfirmBatch()` **must never** map `consumeChanges === 0` blindly to `409`:
     ```ts
     const consumeChanges = results[k]?.meta?.changes ?? 0;
     if (consumeChanges === 1) {
       return { ok: true };
     }
     const totalPriorChanges = results
       .slice(0, k)
       .reduce((sum, r) => sum + (r?.meta?.changes ?? 0), 0);
     if (totalPriorChanges === 0) {
       // Safe B6-a / B6-b zero-write exit; release/return 409 OAUTH_CONFIRM_LEASE_LOST
       return { ok: false, code: 'OAUTH_CONFIRM_LEASE_LOST', httpStatus: 409 };
     }
     // Defense-in-depth: fail closed as 500 if any partial write occurred with consumeChanges === 0
     throw new Error('ATOMIC_COMMIT_UNFENCED_PARTIAL_WRITE_DETECTED');
     ```
4. **Direct vs. Broker Confirmation Parity:**
   - Direct (`buildDirectConfirmBatch`, `cloudflare_oauth_pending`, `action = 'account.connect_oauth_confirm'`) and Broker (`buildBrokerConfirmBatch`, `broker_oauth_pending`, `action = 'account.broker_oauth_confirm'`) share identical `acquirePendingClaimLease()` (`30s` TTL), `<8s` synchronous `extendPendingClaimLease()`, `commitNowIso` `<claimFence>` enforcement, `last_oauth_claim_id` stamping, `stmt_{k-1}` `audit_logs`, `stmt_k` terminal `[CONSUMED]` scrub + `commit_manifest_json`, `stmt_{k+1}` verifier insert, and `totalPriorChanges === 0` `409` verification.
   - Broker additionally binds `<activeBrokerFence>` (`broker_installations.status = 'verified' AND revoked_at IS NULL AND deactivated_by IS NULL AND rotation_state != 'recovery_required'` when `instSource === 'database'`) on all broker statements `0..k`.

### 2.3 All 10 Required Track A Acceptance Scenarios (`[PROPOSED_NOT_IMPLEMENTED]`)

| # | Scenario | Exact DB Outcome | Transaction Rollback Guarantee | HTTP Response | Enforcing Guard(s) |
| :-: | :--- | :--- | :--- | :---: | :--- |
| **1** | **Partial account mutation + verifier** (`stmt_k` omitted or returns `0` changes while `cloudflare_accounts` mutated) | `0` mutated rows (`cloudflare_accounts`, connections, links, audit, pending unchanged) | Full rollback via SQLite `RAISE(ABORT)` caught in `DB.batch()` | **`500`** | `trg_oauth_confirm_commit_verifier_insert` (`ATOMIC_COMMIT_PARTIAL_ACCOUNT_WITHOUT_CONSUME`) |
| **2** | **Partial OAuth connection mutation + verifier** (`cloudflare_oauth_connections` inserted/updated, pending unconsumed) | `0` mutated rows across all tables | Full rollback via `RAISE(ABORT)` in `DB.batch()` | **`500`** | `trg_oauth_confirm_commit_verifier_insert` (`ATOMIC_COMMIT_PARTIAL_CONN_WITHOUT_CONSUME`) |
| **3** | **Partial junction link mutation + verifier** (prior primary demoted or target junction upserted/promoted, pending unconsumed) | `0` mutated rows across all tables | Full rollback via `RAISE(ABORT)` in `DB.batch()` | **`500`** | `trg_oauth_confirm_commit_verifier_insert` (`ATOMIC_COMMIT_PARTIAL_LINK_WITHOUT_CONSUME`) |
| **4** | **Orphan `audit_logs` insert + verifier** (`Scenario B1`, `0` account/conn/link writes, `stmt_k` omitted/`0` changes) | `0` `audit_logs` rows committed; `0` partial mutations | Full rollback via `RAISE(ABORT)` in `DB.batch()` | **`500`** | `ATOMIC_COMMIT_PARTIAL_AUDIT_WITHOUT_CONSUME` + defense-in-depth `trg_audit_logs_oauth_confirm_requires_claim` |
| **5** | **`stmt_k` fails while claim still live & unexpired** (e.g., builder bug omits `stmt_k`, `expected_mode = 'consume'`) | `0` mutated rows across all tables; pending remains `CLAIMED` until TTL or caller `catch` release | Full rollback via `RAISE(ABORT)` in `DB.batch()` | **`500`** | `trg_oauth_confirm_commit_verifier_insert` (`ATOMIC_COMMIT_TERMINAL_PENDING_TRANSITION_FAILED`) |
| **6** | **`'consume'` mode invoked with `claim_id IS NULL`** (synthetic buggy batch omitting claim identity) | `0` mutated rows across all tables | Full rollback via `RAISE(ABORT)` (fixes `B.0.7:261,280,294,334`) | **`500`** | `ATOMIC_COMMIT_CLAIM_ID_REQUIRED` (`RAISE(ABORT)`) |
| **7** | **Expired claim before `DB.batch()` (`Scenario B6-a`)** (`claim_expires_at <= commit_now_iso` across identically fenced `0..k`) | `0` writes in `stmts 0..k`; pending stays expired-claim (`consumed_at IS NULL`); verifier row `0` | `0`-mutation no-op; `totalPriorChanges === 0` verified in TS | **`409` `OAUTH_CONFIRM_LEASE_LOST`** | `<claimFence>` (`0..k`) + `RAISE(IGNORE)` (`0` partial rows) + TS `totalPriorChanges === 0` check |
| **8** | **Stolen/replaced claim before `DB.batch()` (`Scenario B6-b`)** (`claim_B` replaced `claim_A` after TTL expiry) | `0` writes by `claim_A`; `claim_B` lease & tokens untouched; verifier row `0` | `0`-mutation no-op; `totalPriorChanges === 0` verified in TS | **`409` `OAUTH_CONFIRM_LEASE_LOST`** | `<claimFence>` (`p.claim_id = :claimA`) + `RAISE(IGNORE)` + TS `totalPriorChanges === 0` check |
| **9** | **Broker mid-probe installation revocation** (`broker_installations` revoked between `acquirePendingClaimLease` and `buildBrokerConfirmBatch` commit) | `0` account/link/audit mutations; `broker_oauth_pending` either `0` mutations or scrubbed `[REVOKED]` by revocation service (`broker-installation.ts:1012-1052`) | Either `<activeBrokerFence>` produces `0` writes across `0..k` or partial write rolls back via `RAISE(ABORT)` | **`403` / `409`** *(never `200`)* | `<brokerClaimFence + activeBrokerFence>` + `trg_broker_oauth_pending_atomic_consume` (`BROKER_INSTALLATION_NOT_ACTIVE`) + verifier |
| **10** | **Quarantine batch partial failure** (`oauth_reconciliation_issues` or `audit_logs` written without terminal `[QUARANTINED]` scrub) | `0` partial issue/audit rows committed; pending row not partially corrupted | Full rollback via `RAISE(ABORT)` in `DB.batch()` | **`500`** | `ATOMIC_QUARANTINE_PARTIAL_WRITE_WITHOUT_TERMINAL` + `ATOMIC_QUARANTINE_TERMINAL_TRANSITION_FAILED` |

---

## 3. Track B Findings and Remote Reconciliation Recovery Protocol

### 3.1 Verified Remote D1 HTTP `/query` Atomicity Reality (`[EXISTING]` + `[STATIC DESIGN ANALYSIS]`)

- **How `LocalD1Database.batch()` and Worker `env.DB.batch()` work:**
  - `LocalD1Database.batch()` (`src/runtime/d1-sqlite.ts:192-215`) wraps statements in `BEGIN IMMEDIATE ... COMMIT` and rolls back on exception.
  - Cloudflare Worker `env.DB.batch()` executes statements inside an atomic D1 SQLite transaction server-side.
- **How Cloudflare D1 REST `/query` works (`src/worker/cloudflare-api.ts:1163-1196` `[EXISTING]`):**
  - `queryD1Database()` issues a single HTTP `POST /accounts/${accountId}/d1/database/${databaseId}/query` with `{ sql, params }` and `30_000ms` timeout.
  - **Each HTTP `/query` request is an independent auto-commit execution.** Multiple `/query` calls **never** share a transaction, snapshot, or rollback domain.
- **Why `RemoteD1HttpAdapter implements D1DatabaseLike` (`T0_T5_IMPLEMENTATION_SPECIFICATION.md:66, 144, 483`) Must Be Rejected:**
  - Exposing `.batch(statements)` over sequential HTTP calls violates the `D1DatabaseLike` semantic contract (`src/worker/types.ts:170-183`). Any future caller or helper importing `D1DatabaseLike` (such as `buildDirectConfirmBatch`, `refreshOAuthTokenWithLease`, or `rotateAllEncryptedSecrets`) would silently lose multi-statement atomicity if ever passed `RemoteD1HttpAdapter`.

### 3.2 Two Strictly Separated Database Interfaces (`[PROPOSED]`)

| Interface | Allowed Implementations | Methods Exposed | Permitted Callers | Compile-Time Prohibition |
| :--- | :--- | :--- | :--- | :--- |
| **`TransactionalD1Database`** *(runtime `D1DatabaseLike`)* | • Cloudflare Worker `env.DB`<br>• `LocalD1Database` (`src/runtime/d1-sqlite.ts`) | `prepare(sql)`, **atomic `batch<T>(stmts)`**, `exec(sql)` *(dev/test)* | All HTTP routes, OAuth pending claims (`T2`), refresh leases (`T3`), encryption rotation (`T4`), `auth-cleanup`, `TC-*` tests | **Cannot** be satisfied by `RemoteD1HttpAdapter`. |
| **`RemoteReconciliationDatabase`** *(in `scripts/deployment/remote-d1-adapter.ts`)* | • `RemoteD1HttpClient` (CLI-only REST `/query` wrapper) | • `queryReadOnly<T>(sql, params)`<br>• `executeSingleAtomicStatement<T>(sql, params)`<br>• `executeIdempotentStatement<T>(sql, params)` | **Only** `scripts/reconcile-oauth-0039.ts` (Step 10 cursor loop + Step 11 read-only assertions + read-only `verifyAllEncryptedSecrets` audit mode) | **NO `.batch()` method** (`batch?: never`), cannot be passed to any `TransactionalD1Database` function. |

### 3.3 Full Step 10 Non-Transactional Recovery Protocol (`[PROPOSED]`)

Because Step 10 runs over non-transactional HTTP `/query` calls while **`CLAREOS_MAINTENANCE_MODE = "true"`** blocks all HTTP mutations, cron tasks, and queue executions:

1. **Run Identity & Idempotency Key:**
   - Each invocation checks `oauth_reconciliation_runs` (`run_type = 'migration_0039_step10'`).
   - If a `'running'` run exists without `--resume`: **abort immediately** (require explicit operator `--resume` after crash inspection).
   - If `--resume` is passed: resume the interrupted `'running'` or `'failed'` `run_id` starting strictly from `last_processed_connection_id` (`WHERE id > COALESCE(:cursor, '') ORDER BY id ASC LIMIT 50`).
   - All secondary junction inserts (`is_primary_for_account = 0`) use `INSERT OR IGNORE` / `ON CONFLICT(connection_id, cloudflare_account_id) DO NOTHING` (`0039` `UNIQUE(connection_id, cloudflare_account_id)`).
   - All issue inserts use `ON CONFLICT(source_table, source_id, issue_code) WHERE resolution_status = 'open' DO NOTHING` (`idx_oauth_recon_issues_dedup`).
2. **Deterministic Per-Batch Write Ordering (`LIMIT 50` Connections):**
   - **Phase 1 (Read-Only Fetch):** `queryReadOnly` up to 50 direct `cloudflare_oauth_connections` (`WHERE id > :cursor ORDER BY id ASC LIMIT 50`), plus existing junction rows and `cloudflare_accounts` metadata for those `organization_id`s (**omitting all encrypted token/IV columns**).
   - **Phase 2 (Child Secondary Links & Issues — Idempotent Single Statements):**
     - Parse `authorized_account_ids_json` purely as read-only input.
     - For each referenced Cloudflare account ID matching a direct non-broker `cloudflare_accounts` row in the same `organization_id` without an existing junction row for `connection_id`: `executeIdempotentStatement` inserting `cloudflare_oauth_connection_accounts` with `is_primary_for_account = 0`, `last_oauth_claim_id = NULL`, conservative provenance.
     - For malformed `authorized_account_ids_json`, missing accounts, cross-org references, or `connection_origin = 'broker'` collisions: `executeIdempotentStatement` inserting a deduplicated secret-free row in `oauth_reconciliation_issues` (`buildQuarantineEvidenceJson()` / allowlisted metadata).
   - **Phase 3 (Connection Rollup Aggregates — Idempotent Absolute Setters):**
     - `executeIdempotentStatement` updating `cloudflare_oauth_connections.scope_discrepancy_summary_json` & `granted_features_json` (calculated via `evaluateGrantedFeatureAccess()`, strictly never upgrading provenance rank or modifying `authorized_account_ids_json`).
   - **Phase 4 (Cursor Checkpoint — Strictly LAST per Batch):**
     - Execute `executeSingleAtomicStatement` updating `oauth_reconciliation_runs` (`last_processed_connection_id = :lastBatchConnId`, plus **absolute persisted totals** `total_connections_scanned = :cumulativeScanned`, `secondary_links_inserted = :cumulativeLinks`, `issues_recorded = :cumulativeIssues` computed or `COUNT(*)`-derived, **never relative `col = col + :delta`**!).
   - **Phase 5 (Run Completion):**
     - After `< 50` connections remain, execute `UPDATE oauth_reconciliation_runs SET status = 'completed', completed_at = :nowIso WHERE id = :runId AND status = 'running'`.
3. **Partial-Success Detection & Mid-Batch Crash Handling:**
   - Every `/query` call checks `result.success === true`. If any HTTP error, `429/5xx` retry exhaustion, SQL constraint failure, or process interruption occurs mid-batch:
     - Best-effort `UPDATE oauth_reconciliation_runs SET status = 'failed', error_message = :sanitizedError WHERE id = :runId AND status = 'running'` (leaving `last_processed_connection_id` at the **last completely finished batch**).
     - Write non-secret diagnostic receipt `/tmp/clareos-reconcile-<env>-<ts>.json`.
     - **Crash Between Phase 2 & Phase 3:** `--resume` re-scans the same batch, skips already-inserted junction/issue rows via `ON CONFLICT DO NOTHING`, and completes Phase 3 + Phase 4 cleanly.
     - **Crash Between Phase 3 & Phase 4:** `--resume` re-runs the batch idempotently and advances cursor.
     - **Crash Between Phase 4 & Phase 5:** `--resume` fetches `0` remaining connections and transitions cleanly to `'completed'`.
4. **Retry Deduplication:**
   - Bounded retries (`3` attempts, `[500, 1500, 3500] ms` + jitter on `429/502/503/504`/network error) are **only** permitted inside `queryReadOnly` and `executeIdempotentStatement` (and because Phase 4 sets absolute values rather than `+= delta`, even an ambiguous timeout on Phase 4 checkpointing cannot inflate counters).
5. **Secret-Free Failure Recording:**
   - Pass `error_message` and JSON receipt fields through `redactSecrets()` and a non-secret allowlist (`runId`, `env`, `cursor`, `stage`, `httpStatus`, `sqliteCode`, `counts`). Never log `CLOUDFLARE_API_TOKEN`, D1 tokens, ciphertexts, IVs, or raw account tokens.
6. **Independent Step 11 Verification:**
   - Regardless of how many Step 10 retries/resumes ran, Step 11 executes independent read-only invariant queries + `GA-10` SQL FK orphan queries + `verifyAllEncryptedSecrets()` (`17/28`) before `scripts/deploy.ts --mode=upgrade --skip-migrate` is permitted to deploy the `39`-migration Worker.

### 3.4 Guarantees Explicitly Impossible Without a Real Database Transaction

The specification and operators **must** explicitly recognize what `RemoteReconciliationDatabase` **cannot** guarantee:
1. **No Cross-Statement Atomic Rollback:** If Step 10 fails after writing 3 of 10 secondary links in Batch #4, those 3 links remain committed in remote D1 until `--resume` completes Batch #4 (or Step 5 D1 backup is restored).
2. **No Multi-Statement Snapshot Isolation Under Concurrent Writers:** Separate HTTP `/query` calls do not hold an isolated snapshot lock; therefore **`CLAREOS_MAINTENANCE_MODE = "true"` + `>= 45s` drain MUST stay enabled** throughout Steps 6–11.
3. **Incompatible With Request-Path Workflows:** Pending OAuth confirm (`T2`), refresh leases (`T3`), and key rotation writes (`T4`) **must never** run over `RemoteReconciliationDatabase`.

---

## 4. Track C Queue Maintenance Findings and Durable Recovery Design

### 4.1 Verified Local vs. Cloudflare Queue Mechanics (`[EXISTING]`)

| Property | `LocalQueue` (`src/runtime/queue-local.ts:293-360` `[EXISTING]`) | Cloudflare Queues Runtime (`[EXISTING]` config + CF semantics) |
| :--- | :--- | :--- |
| **Config & Retry Ceiling** | `maxDeliveryAttempts = 3` (`DEPLOY_MAX_RETRIES = "3"` in `wrangler.toml:54,81,108`). | `wrangler.toml:33-42` (`[[queues]]` commented out for Workers Free compat): `DEPLOY_QUEUE = "clareos-deploy-queue"`, `max_retries = 3`, `dead_letter_queue = "clareos-deploy-dlq"`. |
| **Maintenance Reschedule API** | `controls.defer({ delaySeconds })` (`:313-331`) sets `status = 'pending', available_at = future` **without incrementing `attempt`**. | **No `defer()` API exists** on Cloudflare `Message<T>` (`src/worker/types.ts:185-205`). Only `msg.retry({ delaySeconds })` exists, which **increments delivery attempt count** toward `max_retries = 3`! |
| **Failure / Exhaustion Consequence** | `controls.retry()` (`:333-360`) dead-letters once `attempt > 3`. | Calling `msg.retry({ delaySeconds: 60 })` in maintenance exhausts `max_retries = 3` in **`3 × 60s = 180 seconds (~3 minutes)`**, sending jobs to **`clareos-deploy-dlq`** (or **permanently losing messages** if `dead_letter_queue` is disabled!). |
| **Existing D1 Durable Fallback (`0010`/`0011` `[EXISTING]`)** | `deployment_outbox` (`migrations/0010_deployment_reliability.sql:3-18`), `deployments.queue_status` + `deployment_dlq` (`migrations/0011_queue_leases_and_attempts.sql:3-32`), `recoverPendingDeploymentOutbox(env)` (`src/worker/services/deployment-engine.ts:453-552`). | Identical D1 tables exist in `clareos-db` / `clareos-db-staging`! |

### 4.2 Why Retry-Only Maintenance (`T0_T5_IMPLEMENTATION_SPECIFICATION.md:134`) Fails & Maximum Safe Duration

- **Why Pure `msg.retry()` Fails:** A Strategy B cutover includes Step 4 (`>= 45s` drain) + Step 5 (`wrangler d1 export` backup) + Step 6 (`0039` DDL) + Step 7 (Step 10 cursor reconcile) + Step 8 (Step 11 assertions) + Step 9 (`--mode=upgrade`) + staging smoke = realistically **`5–20+ minutes`** (longer if Step 10 resumes large organizations).
- **Maximum Safe Maintenance Duration Under Pure `msg.retry({ delaySeconds: 60 })`:** **`< 3 minutes`** (`max_retries = 3`). Even increasing `delaySeconds` toward Cloudflare's `43200s` cap leaves only 3 delivery attempts total and strands jobs delayed hours after maintenance completes. **No safe unbounded maintenance window exists from queue `retry()` alone without D1 outbox parking.**

### 4.3 Durable Maintenance Parking & Post-Maintenance Replay (`[PROPOSED]` — Zero `wrangler.toml` Edits)

Because `T0` must NOT rely on editing `wrangler.toml` queue retry settings (and `[[queues]]` may or may not be bound depending on Paid/Free tier):

1. **Ingress Guard (`T0` HTTP `fetch`):** Once `CLAREOS_MAINTENANCE_MODE = "true"` is set (Step 3), API endpoints immediately return `503 MAINTENANCE_MODE_ACTIVE`, preventing any **new** deployment jobs from being created or enqueued.
2. **Pre-Migration Queue Drain (Step 4, `>= 45s`–`60s`):** Gives already-in-flight jobs and queued messages time to settle or be intercepted by `T0`'s maintenance queue handler **before** Step 6 DDL executes.
3. **Runtime-Aware Maintenance Handler in `handleQueueBatch()` (`src/worker/index.ts:306-360`):**
   - **Case 1 — `LocalQueue` (`typeof msg.defer === 'function'`):** Call `msg.defer({ delaySeconds: 60 })` (0 attempt increment, infinite clean deferral, never `ack()`).
   - **Case 2 — Cloudflare Queues (`typeof msg.defer !== 'function'`):** **Park-Then-Ack Using Existing `deployment_outbox` (`0010`) + `deployments` (`0011`):**
     - Check deployment row in D1 (`SELECT id, organization_id, batch_id, status FROM deployments WHERE id = ? AND organization_id = ?`).
     - If missing or already terminal (`status IN ('Success', 'Cancelled', 'Failed')`): call `msg.ack()` cleanly.
     - Otherwise, execute an atomic D1 `DB.batch()` (`TransactionalD1Database`):
       1. Update `deployments`: `SET queue_status = 'queued', next_retry_at = NULL, lease_owner = NULL, lease_expires_at = NULL, status = CASE WHEN status IN ('Validating', 'Running') AND lease_owner IS NULL THEN 'Queued' ELSE status END` (leaving any genuinely leased row untouched).
       2. Upsert/park `deployment_outbox`: if a `'pending'` outbox row for `deployment_id` already exists, reset `attempts = 0, last_error = 'Deferred during maintenance window'`; else `INSERT INTO deployment_outbox (id, organization_id, batch_id, deployment_id, payload_json, status, attempts, last_error, created_at) VALUES (?, ?, ?, ?, ?, 'pending', 0, 'Deferred during maintenance window', ?)`.
     - **ONLY after D1 confirms the outbox park commit succeeded**, call **`msg.ack()`**!
     - **Transient DDL Fallback:** If D1 throws a transient error during the brief Step 6 `0039` DDL lock (`~seconds`), **do NOT call `msg.ack()`** — log `queue.maintenance_park_deferred` and call `msg.retry({ delaySeconds: 60 })` so Cloudflare Queues holds the message across the short DDL lock and parks it cleanly once D1 resumes normal writes.
4. **Prompt Post-Maintenance Replay (`CLAREOS_MAINTENANCE_MODE = "false"`):**
   - Upon lifting maintenance mode:
     - `scheduled()` (`*/15` cron) and `recoverPendingDeploymentOutbox(env)` (`src/worker/services/deployment-engine.ts:453`) automatically reclaim `'pending'` `deployment_outbox` rows (`attempts < 10`) and re-dispatch them onto `DEPLOY_QUEUE` / local recovery.
     - To avoid waiting up to 15 minutes for the next cron tick, the Step 10/11 un-gate runbook verifies outbox/DLQ state (`SELECT COUNT(*) FROM deployment_outbox WHERE status = 'pending'` and `listDeploymentDlq()`/`getDeploymentQueueHealth()` -> `0` unexpected maintenance DLQ entries) and triggers immediate post-un-gate `recoverSelfHostedDeploymentState` / `recoverPendingDeploymentOutbox` replay (via existing admin/queue recovery path).
5. **Distinction Between Repo Facts vs. `Gate B2` Assumptions:**
   - `[EXISTING]`: `LocalQueue.defer()` semantics (`queue-local.ts:313-331`), `max_retries = 3` (`wrangler.toml:41,54`), `deployment_outbox` (`0010`), `deployment_dlq` (`0011`), `recoverPendingDeploymentOutbox()` (`deployment-engine.ts:453`).
   - `[UNVERIFIED]` (must be verified in `Gate B2` staging): Whether `clareos-staging` binds real Cloudflare Queues (`[[queues]]` uncommented on Paid plan) or uses `ALLOW_NON_DURABLE_QUEUE = "true"`, exact `msg.retry()` delay accuracy under Cloudflare runtime, and prompt outbox replay behavior under real staging conditions.

---

## 5. Track D Step 10 Write-Scope and Checkpoint Rules

### 5.1 Authoritative Reclassification

> **Mandatory Classification (`[PROPOSED CORRECTION]`):**  
> Step 10 (`oauth-reconciliation.ts` invoked via `scripts/reconcile-oauth-0039.ts`) is **NOT** a read-only check. It is a:  
> **`Controlled, resumable, non-transactional-across-HTTP reconciliation.`**  
> Only **Step 11** (`runOAuthStep11Assertions` + read-only `verifyAllEncryptedSecrets`) is read-only.

### 5.2 Complete Step 10 Table & Column Write-Scope Boundary (`[PROPOSED]`)

| Table | Step 10 Access | Exact Permitted Mutations | Strictly Prohibited Columns / Operations |
| :--- | :---: | :--- | :--- |
| **`oauth_reconciliation_runs`** | **Read / Write** | `INSERT` new run (`status = 'running'`); `UPDATE last_processed_connection_id`, absolute metrics (`total_connections_scanned`, `secondary_links_inserted`, `issues_recorded`), `status` (`'completed'|'failed'`), `completed_at`, sanitized `error_message`. | Never store tokens, API keys, or non-deterministic relative `+ delta` counter increments. |
| **`oauth_reconciliation_issues`** | **Read / Write** | `INSERT ... ON CONFLICT(source_table, source_id, issue_code) WHERE resolution_status = 'open' DO NOTHING` with strict allowlisted secret-free `raw_evidence_json`. | Never insert raw `accounts_json`, tokens, ciphertexts, IVs, emails, or `token_hash`; never auto-resolve historical issues silently. |
| **`cloudflare_oauth_connection_accounts`** | **Read / Write (Secondary Only)** | `INSERT OR IGNORE` / `ON CONFLICT DO NOTHING` for missing historical **non-primary** links (`is_primary_for_account = 0`, `last_oauth_claim_id = NULL`, `link_status` `'active'|'error'|'expired'`, conservative scope summaries, `authorized_features_json`, `workers_read_verified`). | **NEVER** insert or promote `is_primary_for_account = 1`; **NEVER** demote or modify existing primary links (`is_primary_for_account = 1`); **NEVER** mutate `link_status` of existing `'disconnected'|'revoked'|'superseded'` links. |
| **`cloudflare_oauth_connections`** | **Read + Derived Rollup Write** | `UPDATE` **only** derived aggregate columns (`granted_features_json`, `scope_discrepancy_summary_json`, conservative `missing/extra/rejected/lost_scopes_json` union if warranted, `updated_at`) for direct non-broker connections. | **NEVER** mutate `authorized_account_ids_json` (raw evidence untouched!), `encrypted_access_token`, `access_token_iv`, `encrypted_refresh_token`, `refresh_token_iv`, `key_version`, `status`, `refresh_lock_*`, `last_oauth_claim_id`, or **upgrade** `scope_grant_status` / `scope_response_provenance` / `scope_confirmed_by_provider = 1`. |
| **`cloudflare_accounts`** | **Read-Only (Non-Secret Cols)** | `SELECT id, organization_id, auth_type, connection_origin, oauth_connection_id, status, scope_*` *(zero writes!)*. | **ZERO writes** in Step 10 (respects Trigger `9.4` pointer ownership & primary lifecycle); **never select** `encrypted_*`, `*_iv`, `key_version` in Step 10. |
| **`cloudflare_oauth_pending`, `broker_oauth_pending`, `oauth_states`, `broker_oauth_states`, `broker_installations`, `audit_logs`, `oauth_confirm_commit_verifier`** | **Excluded / Untouched** | None (broker rows excluded via `COALESCE(connection_origin, 'direct') != 'broker'`). | **ZERO reads of secrets and ZERO writes.** Broker accounts & connections remain `connection_origin = 'broker'`, `oauth_connection_id = NULL`. |

### 5.3 Checkpoints, Claim/Lease Rules, Evidence Hygiene & Stop Conditions (`[PROPOSED]`)

1. **Idempotency & Cursor Checkpoints:** `WHERE id > COALESCE(:cursor, '') ORDER BY id ASC LIMIT 50` (excluding deleted/disconnected/revoked/broker edge cases safely per `B.0.2:1048`), checkpointing `last_processed_connection_id` only after all Phase 2 & Phase 3 writes in that batch succeed.
2. **No Pending Claim / Refresh Lease Interference:** Step 10 runs strictly under `CLAREOS_MAINTENANCE_MODE = "true"` after the `>= 45s` lease drain, sets `last_oauth_claim_id = NULL` on secondary junction inserts, and never touches `refresh_lock_*` or `claim_*`.
3. **Audit & Evidence Hygiene:** Every `oauth_reconciliation_issues.raw_evidence_json` and `/tmp/clareos-reconcile-<env>-<ts>.json` passes through a strict non-secret allowlist + `redactSecrets()`.
4. **Crash / Retry Recovery:** Identical to §3.3 — prior completed batches stay safely ahead of `last_processed_connection_id`; the interrupted batch re-runs deterministically via `--resume` with `ON CONFLICT DO NOTHING` and absolute progress counts.
5. **Independent Step 11 Read-Only Verification:** Executes after Step 10 reports `'completed'`, asserting: `0` dangling `oauth_connection_id`, `0` invalid primary links (`disconnected`/`revoked`/`superseded`), `>= 1` `'completed'` and `0` `'running'|'failed'` `oauth_reconciliation_runs`, `0` `oauth_confirm_commit_verifier` rows, `0` `_mig*`/`*_new` tables, `0` `GA-10` remote SQL FK orphans, and clean read-only `verifyAllEncryptedSecrets()` (`17/28`).
6. **Mandatory Operator Stop-and-Investigate Conditions (Hard Halts):**
   - Existing `'running'` run encountered without explicit `--resume` (prevents concurrent Step 10 execution).
   - Live `/api/health` fails to report `maintenance: true` (refuse remote mutation outside maintenance!).
   - Any Trigger `9.2` / `9.4` SQL error, `FOREIGN KEY constraint failed`, or schema drift error during Step 10.
   - Anomalous cross-organization link reference or broker collision (`connection_origin = 'broker'` referenced by a direct connection's `authorized_account_ids_json`) when volume exceeds expected legacy anomalies -> record issue, halt before un-gating, inspect issue table.
   - Any single Step 11 invariant > 0 or `verifyAllEncryptedSecrets()` < `17/28` -> **HARD-BLOCK Step 9 Worker deploy**, keep `CLAREOS_MAINTENANCE_MODE = "true"`, remediate forward (`--resume` / SQL) or restore Step 5 D1 backup.

---

## 6. Updated Acceptance and Failure-Injection Test Matrices

*(Status of all tests below: **`[PROPOSED_NOT_IMPLEMENTED]`** — `0` tests implemented or executed in this read-only audit pass; mandatory for **`Gate B1`**.)*

### 6.1 Track A — Transaction & Verifier Matrix (`tests/phase1fb-pending-transactions.test.ts` + `B.0.8`)

- All **10 scenarios** enumerated in **§2.3** (`TC-A-01..10` expanded to explicitly verify: partial account, partial connection, partial junction, `B1` orphan audit, live-claim `stmt_k` omitted, `claim_id IS NULL` in `'consume'` mode -> `ATOMIC_COMMIT_CLAIM_ID_REQUIRED`, `B6-a` expired lease `0`-write `409`, `B6-b` stolen lease `0`-write `409`, broker mid-probe installation revocation, and partial quarantine rollback), **plus** synthetic negative test verifying TS throws `500 ATOMIC_COMMIT_UNFENCED_PARTIAL_WRITE_DETECTED` if mocked `results[0..k-1]` has `changes > 0` alongside `consumeChanges === 0`.

### 6.2 Track B — Remote Reconciliation Failure-Injection Matrix (`tests/phase1fb-migration-0039.test.ts`)

| Test ID | Remote Write Boundary / Fault Injected (`MockRemoteD1Http`) | Expected Recovery & Invariant Result (`[PROPOSED_NOT_IMPLEMENTED]`) |
| :-: | :--- | :--- |
| **`TC-RMT-01`** | **Compile-time / runtime interface boundary** | Type-level & runtime check that `RemoteReconciliationDatabase` has **no `.batch()`** and cannot be passed to `buildDirectConfirmBatch`, `refreshOAuthTokenWithLease`, or `rotateAllEncryptedSecrets`. |
| **`TC-RMT-02`** | **Crash after Phase 2 partial secondary link insert** (links `1..2` of `5` in Batch 1 inserted, call #3 throws `502`/`504`) | Run marks `'failed'`; `last_processed_connection_id` stays at prior cursor (`NULL`); `--resume` inserts links `3..5` with `0` duplicates on `1..2` and completes cleanly. |
| **`TC-RMT-03`** | **Crash after Phase 2 issue insert before Phase 3 connection rollup** | `oauth_reconciliation_issues` dedup index (`idx_oauth_recon_issues_dedup`) prevents duplicate open issue on `--resume`; Phase 3 completes deterministically. |
| **`TC-RMT-04`** | **Crash after Phase 3 connection rollup before Phase 4 cursor checkpoint** | `--resume` re-processes Batch 1 idempotently (`0` dupes, identical `granted_features_json`, `authorized_account_ids_json` byte-for-byte unchanged) and advances cursor cleanly. |
| **`TC-RMT-05`** | **Transient `429`/`503` timeout on Phase 4 checkpoint after D1 applied it** | Bounded retry succeeds or `--resume` computes exact absolute metrics (`total_connections_scanned`, `secondary_links_inserted`, `issues_recorded`) without double-counting. |
| **`TC-RMT-06`** | **Crash after final batch cursor advance before Phase 5 `'completed'`** | `--resume` scans `0` remaining connections and marks run `'completed'`; Step 11 passes `100%`. |
| **`TC-RMT-07`** | **Concurrent/accidental second Step 10 invocation while `'running'`** | Invocation without `--resume` refuses immediately (`0` mutations). |
| **`TC-RMT-08`** | **Secret hygiene & read-only enforcement under failure** | Inject error with token fixtures present: `oauth_reconciliation_runs.error_message`, `raw_evidence_json`, and CLI JSON summary contain **0** tokens/ciphertexts/IVs; `authorized_account_ids_json` and `cloudflare_accounts` stay untouched. |

### 6.3 Track C — Queue Maintenance Durability Matrix (`tests/phase1fb-maintenance-mode.test.ts`)

| Test ID | Scenario | Expected Result (`[PROPOSED_NOT_IMPLEMENTED]`) |
| :-: | :--- | :--- |
| **`TC-QMNT-01`** | **`LocalQueue` under maintenance > 10 simulated deliveries (`delay > 10m`)** | Calls `msg.defer({ delaySeconds: 60 })`; `attempt` stays unchanged (`1`); `0` `dead_letter` entries; executes promptly once `CLAREOS_MAINTENANCE_MODE = "false"`. |
| **`TC-QMNT-02`** | **Cloudflare Queue runtime (no `.defer`) under maintenance for `10+` messages / multi-minute window** | Parks job into `deployment_outbox` (`status = 'pending'`, `attempts = 0`) + resets `deployments` (`queue_status = 'queued'`) in D1 **before calling `msg.ack()`**; `max_retries = 3` never exhausted; `0` `deployment_dlq` entries. |
| **`TC-QMNT-03`** | **Transient D1 failure during maintenance park (simulating Step 6 DDL lock)** | Does **NOT** call `msg.ack()`; calls `msg.retry({ delaySeconds: 60 })` fallback; parks cleanly once D1 lock clears. |
| **`TC-QMNT-04`** | **Already-terminal deployment (`Success`/`Cancelled`/`Failed`) delivered during maintenance** | Skips outbox re-park and calls `msg.ack()` cleanly without creating duplicate work. |
| **`TC-QMNT-05`** | **Post-maintenance outbox replay (`CLAREOS_MAINTENANCE_MODE = "false"`)** | `recoverPendingDeploymentOutbox(env)` drains parked outbox rows back to `DEPLOY_QUEUE` cleanly without `503` blocking or duplicate deployment runs. |

### 6.4 Track D — Step 10 Write-Scope & Step 11 Gate Matrix (`tests/phase1fb-migration-0039.test.ts`)

- **`TC-STEP10-01` (Write-Scope Boundary):** Assert Step 10 makes **0** mutations to `cloudflare_accounts`, **0** promotions to `is_primary_for_account = 1`, **0** mutations to `authorized_account_ids_json`, **0** writes to broker connections/accounts or pending/state/audit/verifier tables, and **0** provenance upgrades (`'unknown_unconfirmed'` stays `'unknown_unconfirmed'`).
- **`TC-STEP10-02` (Stop Conditions & Step 11 Blocking):** Verify CLI refuses to run when `/api/health` has `maintenance !== true` (live mode), refuses duplicate run without `--resume`, and Step 11 hard-blocks `deploy.ts --mode=upgrade --skip-migrate` on any `'failed'`/`'running'` reconciliation run, `GA-10` FK orphan, or `< 17/28` encryption failure.

---

## 7. Cross-Track Consistency Review

Verified alignment across `B.0.4` → `B.0.5` → `B.0.6` → `B.0.7` → `B.0.8`, `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md`, `PHASE_1F_B_GATE_A_B1_FINAL_CORRECTION_AUDIT.md`, and `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md`:

| Preserved Design Invariant | Verification Across Documents & This Addendum | Status |
| :--- | :--- | :---: |
| **17 D1 Encrypted Tables / 28 Ciphertext-IV Pairs / 2 KV Prefixes / 7 Pair States** | Superseding `B.0.5` count (`17` tables / `28` pairs, replacing `B.0.3`/`B.0.4`'s earlier `"24 pairs"` label), `2` transient KV prefixes (`mfa_pending`, `oauth_exchange`, `>= 15m` drain), and `7` `PairVerificationClassification` states (`4` qualifying + `3` blocking) remain **100% preserved** (`IMPLEMENTATION_SPEC:40, 314-345`). | **Consistent** |
| **Exact Audit-to-Claim Binding (`B08-01`)** | `trg_audit_logs_oauth_confirm_requires_claim` + `idx_audit_logs_oauth_confirm_claim` (`actor_user_id`, `organization_id`, `pendingTable`, `pendingId`, `claimId`, `commitEventId`, `A01`–`A12`) preserved unchanged; strengthened in Track A with mandatory `claim_id` presence on `expected_mode = 'consume'`. | **Consistent** |
| **Disjoint Pre- vs. Post-Claim Quarantine (`B08-02`)** | Unified `buildPendingQuarantineBatch()` + `trg_*_quarantine_guard` (`'PENDING_PAYLOAD_INVALID'` pre-claim vs `'PENDING_POST_CLAIM_PAYLOAD_INVALID'`/`'PENDING_DECRYPT_FAILED'` post-claim, `B01`–`B12`) preserved verbatim. | **Consistent** |
| **Direct vs. Broker Separation** | `connection_origin = 'broker'`, `broker_oauth_pending` (`scope_grant_status = 'unknown_omitted'`), `oauth_connection_id = NULL`, and Step 10 `COALESCE(connection_origin, 'direct') != 'broker'` exclusion preserved across all 4 tracks. | **Consistent** |
| **Shared Atomic Confirm + 3-Branch Refresh Lease** | `buildDirectConfirmBatch()` / `buildBrokerConfirmBatch()` (`30s`/`<8s` claims) and 3-branch `refreshOAuthTokenWithLease()` (`45s`/`15s`/`10s` + `12s`/`5s`/`8s`/`6s` timeouts) remain structurally intact and hardened by Track A. | **Consistent** |
| **Strategy B + Non-Circular `Gate B1` / `Gate B2` / `Gate C` (`GA-06`–`GA-10`)** | Pre-`0039` `T0` (`38`-migration artifact, `GA-09`), `/api/health` HTTP `200` `maintenance: true`, non-circular staging (`Gate B2`) & production (`Gate C`) 11-step transitions, `GA-10` SQL FK orphan checks, and non-destructive baseline rules (`GA-08`) remain **100% intact**, reinforced by Track B (`RemoteReconciliationDatabase`), Track C (durable outbox parking), and Track D (Step 10 write-scope + stops). | **Consistent** |
| **Isolated `T8` Turnstile PR** | `src/worker/services/sites-apps-service.ts:1684` (`encrypted_secret` vs. `encrypted_secret_key`) stays strictly isolated in a separate PR outside `0039` (`IMPLEMENTATION_SPEC:43, 109, 479`). | **Consistent** |

---

## 8. Exact Clauses That Must Be Added or Corrected in `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md`

*(Because this task is strictly read-only, `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` was **not** edited. Apply the following exact amendments before `Gate B1` sign-off.)*

1. **Track A — Pending Confirmation `RAISE(IGNORE)` vs `RAISE(ABORT)` & Verifier `claim_id` Check (`:216, :399, :421, :432`):**
   - **Replace clause at `:216`** (`"...inspect \`consumeChanges === 0\` (meaning \`RAISE(IGNORE)\` exited on expired/stolen lease -> \`409 OAUTH_CONFIRM_LEASE_LOST\`)"`) **with:**
     > `...inspect consumeChanges: if consumeChanges === 0, verify totalPriorChanges (across batchResults[0..k-1]) === 0 before mapping to 409 OAUTH_CONFIRM_LEASE_LOST (else throw 500 ATOMIC_COMMIT_UNFENCED_PARTIAL_WRITE_DETECTED), because SQLite RAISE(IGNORE) never rolls back prior batch statements and only exits cleanly when <claimFence> prevented all 0..k-1 writes.`
   - **Amend Trigger Verifier row at `:399` & §6.4 (`:421, :432`)** **to add:**
     > `trg_oauth_confirm_commit_verifier_insert MUST enforce SELECT RAISE(ABORT, 'ATOMIC_COMMIT_CLAIM_ID_REQUIRED') WHERE NEW.expected_mode = 'consume' AND (NEW.claim_id IS NULL OR LENGTH(TRIM(NEW.claim_id)) = 0), MUST use RAISE(ABORT) on every partial/audit/terminal failure check, MUST stamp last_oauth_claim_id = :claimId and identical commitNowIso <claimFence> on every statement 0..k-1, and permits RAISE(IGNORE) solely on valid consume/quarantine completion or 0-mutation expired/stolen lease contention.`
2. **Track B — Separate `RemoteReconciliationDatabase` Interface (`:66, :144, :483`):**
   - **Replace `:66` (`RemoteD1HttpAdapter implements D1DatabaseLike`) and `:144` (`Supports batch(statements) by executing sequentially...`) with:**
     > **`RemoteReconciliationDatabase`** (`scripts/deployment/remote-d1-adapter.ts`): non-transactional HTTP `/query` client implementing ONLY `queryReadOnly`, `executeSingleAtomicStatement`, and `executeIdempotentStatement` (**MUST NOT implement `D1DatabaseLike` or expose `.batch()`**). Multi-statement `/query` calls have no shared transaction or rollback; Step 10 enforces child-first idempotent writes (`ON CONFLICT DO NOTHING`), cursor-last checkpointing with absolute persisted progress counters, and maintenance-mode isolation (`§3.3` of Correction Audit).
   - **Replace `:483` (`§9.5` Risk item)** **to require** compile-time separation (`TransactionalD1Database` vs `RemoteReconciliationDatabase`) and failure-injection tests `TC-RMT-01..08`.
3. **Track C — Durable `deployment_outbox` Maintenance Parking (`:36, :131-134, :431, :484`):**
   - **Replace `:134` (`"In Cloudflare Queues runtime ... call msg.retry({ delaySeconds: 60 }) ..."`):**
     > `In Cloudflare Queues runtime (no msg.defer()): never burn max_retries = 3 (~3 min budget) via bare msg.retry() loops across a 5–20+ min maintenance window. Instead, atomically park non-terminal DeployQueueMessages into deployment_outbox (status = 'pending', attempts = 0) + deployments (queue_status = 'queued') inside D1 BEFORE calling msg.ack(). Only call msg.retry({ delaySeconds: 60 }) as a transient fallback if the D1 park query itself fails during an active DDL lock. Replay parked rows post-un-gate via recoverPendingDeploymentOutbox(env) and verify 0 unexpected entries in deployment_dlq. Zero wrangler.toml queue edits required.`
   - **Update `:36`, `:431`, and `:484`** to reference durable `deployment_outbox` parking + `TC-QMNT-01..05`.
4. **Track D — Explicit Step 10 Database-Writing Reclassification & Write-Scope Table (`:64, :145, :345`):**
   - **Amend `:64`, `:145`, and `:345` (`Step 10`)** **to add:**
     > `Step 10 Classification: Controlled, resumable, non-transactional-across-HTTP reconciliation (NOT read-only). Permitted writes are strictly bounded to oauth_reconciliation_runs, oauth_reconciliation_issues (secret-free allowlist, ON CONFLICT DO NOTHING), secondary non-primary cloudflare_oauth_connection_accounts links (is_primary_for_account = 0, last_oauth_claim_id = NULL), and derived direct-connection rollups (granted_features_json, scope_discrepancy_summary_json). Step 10 MUST NEVER write cloudflare_accounts, is_primary_for_account = 1, authorized_account_ids_json, broker rows, pending/state/audit/verifier tables, or token/IV/key columns, and MUST NEVER upgrade scope provenance. Step 11 remains strictly read-only.`

---

## 9. Remaining Unverified Items (`[UNVERIFIED]`)

The following remain unverified until `Gate B1` (local implementation/test) and `Gate B2` (staging execution):

1. **Zero `T0`–`T5` Implementations or Tests Executed (`Gate B1`):** All code paths, `0039` SQL, `trg_oauth_confirm_commit_verifier_insert` edits, `RemoteReconciliationDatabase`, durable `deployment_outbox` queue parking, and all acceptance/failure-injection tests (`§6`) are `[PROPOSED]` / `[PROPOSED_NOT_IMPLEMENTED]`.
2. **Cloudflare Queues Production/Staging Binding (`Gate B2`):** Whether `clareos-staging` / `clareos` run with real Cloudflare Queues (`[[queues]]` enabled on Paid tier) or `ALLOW_NON_DURABLE_QUEUE = "true"`, and exact `msg.retry()` fallback latency during live `0039` DDL locks.
3. **Remote D1 `/query` HTTP Latency, `429` Rate Limits & Trigger `json_each()` CPU (`Gate B2`):** Real Cloudflare API `/query` latency during Step 10 `LIMIT 50` batches and `trg_*_atomic_consume` `json_each()` CPU usage for large multi-account enterprise grants on `clareos-db-staging`.
4. **Live `deployments` Row State Transitions Under D1 Park + `recoverPendingDeploymentOutbox`:** Needs end-to-end verification in both `LocalD1Database` + `LocalQueue` (`Gate B1`) and `clareos-staging` (`Gate B2`).

---

## 10. Explicit Non-Implementation Declaration

This audit was executed **100% read-only** against the certified Pre-`T0` workspace baseline (`/app/applet`):
- **Zero** source files (`src/*`), **zero** scripts (`scripts/*`), **zero** server/config files (`server.ts`, `wrangler.toml`, `package.json`), and **zero** test files (`tests/*`) were created or modified.
- **Zero** migrations were created or modified (`migrations/` remains exactly `0001`–`0038`, `38` files total).
- **`PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` and all prior `PHASE_1F_*` reports remain completely unmodified.**
- **Zero** SQL statements, D1 queries, Vitest tests, TypeScript checks, builds, or Cloudflare deployments were executed.
- **Sole File Created:** `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md`.
