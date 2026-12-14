# ClareOS Phase 1F-B — Final T0–T5 Queue and Transaction Integrity Correction Audit

**Document Status:** Strictly Read-Only Final Integrity Correction Addendum — **Audit & Design Specification Only (`0` Code Changes Applied)**  
**Audited Documents:**  
- `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` *(preserved unmodified)*  
- `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md` *(preserved unmodified)*  
**Authoritative Design Chain:** `B.0.4` → `B.0.5` → `B.0.6` → `B.0.7` → `B.0.8` + `GA-01`–`GA-10` *(Strategy B Controlled Maintenance Transition)*  
**Certified Pre-`T0` Baseline:** `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/` (`462` tracked files, `38` migrations)  
**Deliverable Scope:** Sole new file created in this audit (`PHASE_1F_B_T0_T5_FINAL_INTEGRITY_CORRECTION_AUDIT.md`).  
**Mutation & Execution Guard:** Zero application files, tests, migrations (`0001`–`0038`), scripts, `wrangler.toml`, `package.json`, `.data/`, baselines, or prior specification/audit reports were modified. Zero SQL queries, queue jobs, Vitest runs, builds, or deployments were executed. `ClareOS/auth` and `ClareOS/api` were not accessed.

---

## Test & Verification Status Labels Used Throughout

- **`EXISTING_AND_EXECUTED`**: Already in repository and executed with recorded evidence in this pass (**none** — `0` tests executed in this read-only audit).
- **`EXISTING_NOT_EXECUTED`**: Exists on disk in `tests/` or `src/` today, unexecuted in this read-only audit.
- **`PROPOSED_NOT_IMPLEMENTED`**: Required by this specification for `Gate B1`, not yet implemented or executed in `tests/`.
- **`UNVERIFIED_REMOTE_RUNTIME`**: Live Cloudflare Worker, remote D1, or Cloudflare Queues runtime behavior verifiable only at `Gate B2` staging.

---

## 1. Executive Verdict

### Verdict: **`READY FOR IMPLEMENTATION SPECIFICATION APPROVAL`** *(Superseding §8 Amendments Binding Over Both Prior T0–T5 Spec Documents)*

This final audit resolves all three remaining technical findings raised during independent review:

1. **Active Deployment Lease Corruption Eliminated (Track A):** Replaces the unsafe unconditional `SET lease_owner = NULL, lease_expires_at = NULL` maintenance-parking SQL in `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md:204` with a strict conditional `DB.batch()` fenced on `(status IN ('Queued','Retrying') AND lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso))` or `(status IN ('Validating','Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso AND attempt_count < max_attempts)`. Active unexpired leases (`lease_expires_at > :nowIso`, `120_000 ms` TTL) are **never** cleared, **never** reset to `'Queued'`, and **never** prematurely `ack()`ed. Duplicate `'pending'` outbox rows are prevented inside the atomic batch and further hardened via a proposed partial unique index (`idx_deploy_outbox_pending_unique`).
2. **Defensible Queue Failure, Retry-Exhaustion & DLQ Protocol (Track B):** Separately models all **12** queue failure modes—including brief `0039` DDL locks, prolonged D1 outages exceeding `max_retries = 3`, ambiguous D1 commit timeouts, external `clareos-deploy-dlq` behavior vs. missing DLQ, partial replay failures, and post-maintenance stranded-job recovery (`recoverPendingDeploymentOutbox` + `recoverSelfHostedDeploymentState`). Explicitly states the prolonged-D1-outage boundary (`> max_retries = 3` cannot be buffered in D1 while D1 is unreachable) and specifies exact recovery/mitigation.
3. **Strict Separation of Database-Enforced Rollback vs. Post-Batch Defensive Verification (Track C):** Eliminates every residual ambiguity suggesting TypeScript result-count inspection rolls back transactions. Database atomicity (`BEGIN IMMEDIATE ... COMMIT`, `RAISE(ABORT)` triggers, immutable single-snapshot `<claimFence>`, `ATOMIC_COMMIT_CLAIM_ID_REQUIRED`) enforces full rollback inside SQLite/D1; post-batch TypeScript (`consumeChanges`, `totalPriorChanges`) executes **after commit** solely to distinguish a valid `1`-row consume, a `0`-mutation lease-loss no-op (`409`), or an unexpected unfenced partial-write defect (`500`).

> **Scope Gate:** This verdict authorizes approval of the **specification baseline** (`PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` + `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md` + **binding `§8` amendments from this document**) to proceed toward **`Gate B1`** only upon explicit user sign-off. It does **not** implement code or infer `Gate A`, `Gate B1`, `Gate B2`, or `Gate C` execution sign-off.

---

## 2. Actual Repository Findings

Every design rule below is grounded directly in observed repository files (`0` invented columns or APIs):

| Subsystem | Exact Repository Anchor | Verified Fact (`[EXISTING]`) | Impact on Specification |
| :--- | :--- | :--- | :--- |
| **`deployments` Schema** | `migrations/0001_initial.sql:269-300`, `migrations/0011_queue_leases_and_attempts.sql:3-10` | `status CHECK IN ('Draft','Queued','Validating','Running','Success','Failed','Cancelled','Retrying')`; `attempt_count INTEGER DEFAULT 0`, `max_attempts INTEGER DEFAULT 3`; `lease_owner TEXT`, `lease_expires_at TEXT`, `queue_status TEXT NOT NULL DEFAULT 'queued'` (no `CHECK` on `queue_status`), `last_error_at TEXT`, `next_retry_at TEXT`. Index `idx_deployments_lease(status, lease_expires_at)`. | Active execution states are `status IN ('Validating','Running')` with `lease_expires_at > nowIso`. Expired leases are `lease_expires_at IS NOT NULL AND lease_expires_at <= nowIso`. |
| **Deployment Lease Duration & Heartbeat** | `src/worker/services/deployment-engine.ts:11-12, 45-184, 1175-1263` | `DEPLOYMENT_LEASE_DURATION_MS = 120_000` (**`120s`**, NOT `45s`!), `DEFAULT_DEPLOYMENT_LEASE_HEARTBEAT_INTERVAL_MS = 30_000`. `processDeploymentJob()` acquires lease via atomic `UPDATE ... WHERE (status IN ('Queued','Retrying') OR (status IN ('Validating','Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)) AND (lease_expires_at IS NULL OR lease_expires_at <= ?) RETURNING *`. `DeploymentLeaseHeartbeat.renew()` fences on `WHERE id = ? AND organization_id = ? AND lease_owner = ? AND status IN ('Validating','Running')`. | Previous `CORRECTION_AUDIT` SQL (`:204`) lacked `lease_expires_at <= :nowIso` and unconditionally cleared `lease_owner`/`lease_expires_at`, which would immediately break `DeploymentLeaseHeartbeat.renew()` on active uploads! Also, Strategy B Step 4 drain (`>= 45s` for OAuth) must check active deployment leases (`120s` TTL). |
| **`deployment_outbox` Schema & Dispatch** | `migrations/0010_deployment_reliability.sql:16-31`; `deployment-engine.ts:421-552, 968-984, 1044-1052` | Columns: `id, organization_id, batch_id, deployment_id, payload_json, status CHECK IN ('pending','dispatched','failed'), attempts, last_error, created_at, dispatched_at`. Indexes: `idx_deploy_outbox_status(status, created_at ASC)`, `idx_deploy_outbox_batch(batch_id)`. **No `UNIQUE(deployment_id)` or partial unique index exists today.** `createDeploymentBatch()` inserts `deployments` + `deployment_outbox('pending')` in one `DB.batch()`, then `dispatchOutboxEntry()` dispatches to `DEPLOY_QUEUE` first and marks `'dispatched'` second (marking `'failed'` at `attempts >= 10`). | Without a DB partial unique constraint, naive maintenance `INSERT INTO deployment_outbox` can create duplicate `'pending'` rows. Serialized `DB.batch()` (`UPDATE` + `INSERT ... SELECT WHERE NOT EXISTS`) prevents duplicates in batch execution, AND adding `idx_deploy_outbox_pending_unique` provides DB-level enforcement. |
| **Recovery & DLQ Services** | `deployment-engine.ts:453-650, 2022-2414`; `migrations/0011:15-32`; `src/worker/routes/deployments.ts:451-516` | • `recoverPendingDeploymentOutbox(env)`: processes `WHERE status = 'pending' AND attempts < 10`; marks outbox `'dispatched'` if deployment already `Success`/`Cancelled`/`Failed`; skips active unexpired leases.<br>• `recoverExpiredDeploymentLeases(env)`: moves expired `Validating`/`Running` to `'Retrying'` if `attempt_count < max_attempts`, else `'Failed'` + `queue_status = 'dead_lettered'` + upserts `deployment_dlq (UNIQUE(deployment_id))`.<br>• `recoverSelfHostedDeploymentState(env)`: additionally scans stranded `status IN ('Queued','Retrying') AND lease_owner IS NULL AND attempt_count < max_attempts AND NOT EXISTS (pending outbox)`.<br>• `scheduled()` (`src/worker/index.ts:438-458`) runs `recoverExpiredDeploymentLeases` + `recoverPendingDeploymentOutbox` (NOT `recoverSelfHostedDeploymentState`!). | `recoverSelfHostedDeploymentState()` already exists in repo and recovers stranded `'Queued'`/`'Retrying'` rows whose outbox was `'dispatched'` even if a CF Queue message was dropped when DLQ was absent! |
| **Queue Runtime Config & Consumer** | `wrangler.toml:33-42, 52-54`; `src/worker/index.ts:306-360`; `src/runtime/queue-local.ts:293-370`; `src/worker/cloudflare-entry.ts:136-144` | `wrangler.toml` `[[queues]]` (`clareos-deploy-queue`, `max_retries = 3`, `dead_letter_queue = "clareos-deploy-dlq"`) is commented out unless Paid tier; `ALLOW_NON_DURABLE_QUEUE = "true"`; `DEPLOY_MAX_RETRIES = "3"`. **No `clareos-deploy-dlq` consumer Worker exists.** `LocalQueue` provides `defer()` (no `attempt` bump) + `retry()` (dead-letters at `attempt > 3`). CF Queues has only `msg.retry({ delaySeconds })`. | Bare `msg.retry({ delaySeconds: 60 })` in CF Queues exhausts `max_retries = 3` in `~3 min`. If D1 itself suffers an outage `> max_retries`, CF moves the message to unconsumed `clareos-deploy-dlq` or drops it if DLQ is absent. |
| **D1 Batch Atomicity** | `src/runtime/d1-sqlite.ts:192-215` | `LocalD1Database.batch()` wraps `BEGIN IMMEDIATE ... COMMIT` and calls `ROLLBACK` **exclusively inside `catch (err)`**. | Only SQLite errors (`RAISE(ABORT)`) roll back prior statements; `RAISE(IGNORE)` and `changes === 0` allow commit. |

---

## 3. Corrected Deployment Lease State Machine

Under `CLAREOS_MAINTENANCE_MODE = "true"`, `handleQueueBatch()` (`src/worker/index.ts:306-360`) evaluates each delivered `DeployQueueMessage` against `deployments` + `deployment_outbox` strictly via the 7-state machine below.

> **Time Reference Rule (`[EXISTING]` Schema Alignment):** `deployments.lease_expires_at` (`0011:4`) stores UTC ISO-8601 strings (`new Date(...).toISOString()` at `deployment-engine.ts:138-139, 1178`). An **active lease** is `status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at > :nowIso`. An **expired lease** is `status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso`.

| # | Deployment State | Can Park? | Preserve Existing Lease? | `msg.ack()` Allowed? | `msg.retry()` / `defer()` Rule | Outbox Insert / Update Allowed? | Duplicate Work Prevention |
| :-: | :--- | :---: | :---: | :---: | :--- | :--- | :--- |
| **1** | **Active, unexpired lease owned by another worker**<br>(`status IN ('Validating','Running') AND lease_owner IS NOT NULL AND lease_owner != :currentWorkerId AND lease_expires_at > :nowIso`) | **NO** | **YES** *(100% untouched; never clear `lease_owner`, `lease_expires_at`, `next_retry_at`, or force `'Queued'`)* | **NO** *(unless D1 later confirms terminal completion on retry)* | **`LocalQueue`:** `msg.defer({ delaySeconds: remainingTtlSec })`.<br>**CF Queues:** `msg.retry({ delaySeconds: Math.min(900, Math.max(15, remainingTtlSec)) })` so message re-checks after `120s` lease settles/expires. | **NO** *(never insert `'pending'` outbox while live worker is uploading)* | Conditional SQL `WHERE` excludes `lease_expires_at > :nowIso`; heartbeat on owning worker stays valid; `processDeploymentJob()` ignores expired duplicates. |
| **2** | **Active, unexpired lease owned by the current worker**<br>(`status IN ('Validating','Running') AND lease_owner = :currentWorkerId AND lease_expires_at > :nowIso` or in-flight execution started pre-maintenance) | **NO** | **YES** *(allow in-flight upload/heartbeat to complete or fail cleanly; never demote to `'Queued'`)* | Only when the owning execution finishes `Success`/`Failed`/`Retrying` normally *(not premature maintenance ack)* | If duplicate delivery hits same worker context before completion: handle identically to State 1 (`defer` / bounded `retry` past `remainingTtlSec`). | **NO** | Single-owner CAS on `lease_owner` in `DeploymentLeaseHeartbeat` & completion updates; never races against itself. |
| **3a** | **Expired lease, retryable**<br>(`status IN ('Validating','Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso AND attempt_count < max_attempts`) | **YES** *(reclaims to `'Retrying'`, clears expired lease)* | **NO** *(expired lease `<= :nowIso` reclaimed atomically)* | **YES — ONLY AFTER** atomic 3-stmt D1 `DB.batch()` commits (`depChanges === 1` & outbox `'pending'` present) | **On D1 `DB.batch()` success:** `ack()`, NO `retry()`.<br>**On transient D1 error:** NO `ack()`, `defer()` (`LocalQueue`) or bounded `msg.retry()` (`CF Queues`). | **YES** — reset existing `'pending'` outbox OR `INSERT` 1 `'pending'` row (`attempts = 0`). | CAS `WHERE lease_expires_at <= :nowIso` prevents stealing if another worker reclaimed 1ms earlier (`changes === 0` aborts parking); `NOT EXISTS (status='pending')` prevents duplicate outbox rows. |
| **3b** | **Expired lease, attempts exhausted**<br>(`status IN ('Validating','Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso AND attempt_count >= max_attempts`) | **NO** *(must dead-letter, not re-park for execution!)* | **NO** *(transition to `'Failed'` / `'dead_lettered'`)* | **YES — ONLY AFTER** `recoverExpiredDeploymentLeases` / atomic `DB.batch()` sets `'Failed'` + upserts `deployment_dlq` | No `retry()` once `'Failed'` + `deployment_dlq` committed (`ack()`). On transient D1 error: `defer`/`retry`. | **NO** `'pending'` insert *(mark any stale `'pending'` outbox row `'failed'`/`'dispatched'`)*. | `ON CONFLICT(deployment_id)` on `deployment_dlq` (`0011:28`); `status = 'Failed'` stops all future `processDeploymentJob` / outbox recovery. |
| **4** | **No lease owner (`'Queued'` or `'Retrying'`)**<br>(`status IN ('Queued','Retrying') AND lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso)`) | **YES** | N/A (`lease_owner IS NULL`) | **YES — ONLY AFTER** atomic D1 `DB.batch()` confirms `depChanges === 1` & outbox `'pending'` | **On D1 success:** `ack()`.<br>**On D1 transient lock:** NO `ack()`, `defer()` / bounded `retry()`. | **YES** — update existing `'pending'` outbox row or `INSERT` 1 `'pending'` row (`attempts = 0`). | Atomic `DB.batch()` fences on `status IN ('Queued','Retrying') AND lease_owner IS NULL`; post-maintenance `recoverPendingDeploymentOutbox` + `processDeploymentJob` CAS prevent double run. |
| **5** | **Terminal deployment**<br>(`status IN ('Success','Cancelled','Failed')`) | **NO** | N/A *(preserve final state untouched)* | **YES** *(safe duplicate/late delivery cleanup; mark any obsolete `'pending'` outbox `'dispatched'` per `:493-502`)* | **NO** | **NO** `'pending'` insert; may close obsolete `'pending'` row (`status = 'dispatched'`) if present. | `processDeploymentJob` (`:1171`) & `recoverPendingDeploymentOutbox` (`:493`) reject terminal states; never re-queued. |
| **6** | **Already parked in `deployment_outbox`**<br>(`EXISTS (SELECT 1 FROM deployment_outbox WHERE deployment_id = ? AND status = 'pending')`) | **Idempotent Re-Verify Only** *(inspect `deployments` first!)* | **YES** *(if `deployments` somehow acquired an unexpired lease concurrently, State 1 wins!)* | **YES — ONLY IF** `deployments` is verified `'Queued'`/`'Retrying'` (`lease_owner IS NULL`) OR terminal | If active lease detected (`depChanges === 0` with `lease_expires_at > now`): State 1 (`defer`/`retry`), NO `ack()`. | **Update existing `'pending'` row in place (`attempts = 0`) — NEVER insert a 2nd `'pending'` row!** | `UPDATE deployment_outbox ... WHERE status = 'pending'` + `INSERT ... SELECT WHERE NOT EXISTS (...)` + optional DB partial unique index `idx_deploy_outbox_pending_unique`. |
| **7** | **Duplicate or concurrent delivery of same queue message** | Conditional (serialized by D1 `DB.batch()`) | **YES** *(if Race Winner claimed active execution lease, Loser's `depChanges === 0` preserves Winner!)* | **YES** for duplicate park when `deployments` stays `'Queued'`/`'Retrying'` + `1` pending outbox row exists; **NO** if Winner moved to active execution | If `depChanges === 0`, re-read `deployments`: terminal -> `ack()`; active lease -> State 1 (`defer`/`retry`); transient -> `retry()`. | At most **1** `'pending'` row via `DB.batch()` serialization + `WHERE NOT EXISTS` (+ DB partial unique index). | Atomic SQLite `DB.batch()` serialization (`Stmt 0` + `Stmt 1` + `Stmt 2`) guarantees Loser cannot overwrite Winner's newer `lease_owner`, `lease_expires_at`, or terminal `status`. |

*(Edge check: if `deployments.status = 'Draft'` or row is missing `!existing`, never convert `'Draft'` to `'Queued'`; log warning and `ack()` missing rows identically to `processDeploymentJob:1166-1168`.)*

---

## 4. Corrected SQL Proposal, Based on Actual Schema

### 4.1 Atomic Conditional Maintenance Parking (`TransactionalD1Database` `DB.batch()`)

All **3 statements execute inside a single real `env.DB.batch([...])` transaction** using one captured `:nowIso = new Date().toISOString()` and verified against `migrations/0001_initial.sql`, `0010_deployment_reliability.sql`, and `0011_queue_leases_and_attempts.sql`:

```sql
-- [PROPOSED] Statement 0: Conditionally park ONLY unowned Queued/Retrying rows
-- OR reclaim expired retryable leases. Active unexpired leases (lease_expires_at > :nowIso),
-- exhausted leases (attempt_count >= max_attempts), Drafts, and Terminal rows match 0 rows!
UPDATE deployments
SET status = CASE
      WHEN status IN ('Validating', 'Running') THEN 'Retrying'
      ELSE status
    END,
    queue_status = 'queued',
    lease_owner = NULL,
    lease_expires_at = NULL,
    next_retry_at = NULL,
    updated_at = :nowIso
WHERE id = :deploymentId
  AND organization_id = :organizationId
  AND (
    (
      status IN ('Queued', 'Retrying')
      AND lease_owner IS NULL
      AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso)
    )
    OR
    (
      status IN ('Validating', 'Running')
      AND lease_expires_at IS NOT NULL
      AND lease_expires_at <= :nowIso
      AND attempt_count < max_attempts
    )
  );

-- [PROPOSED] Statement 1: Idempotently refresh an already-parked 'pending' outbox row
-- ONLY if Statement 0 left deployments in an unowned Queued/Retrying state.
UPDATE deployment_outbox
SET attempts = 0,
    last_error = 'Deferred during maintenance window'
WHERE deployment_id = :deploymentId
  AND organization_id = :organizationId
  AND status = 'pending'
  AND EXISTS (
    SELECT 1 FROM deployments d
    WHERE d.id = :deploymentId
      AND d.organization_id = :organizationId
      AND d.status IN ('Queued', 'Retrying')
      AND d.lease_owner IS NULL
      AND (d.lease_expires_at IS NULL OR d.lease_expires_at <= :nowIso)
  );

-- [PROPOSED] Statement 2: Insert 1 'pending' outbox row ONLY if none exists
-- AND deployments is confirmed unowned Queued/Retrying (never inserts on active lease or terminal!).
INSERT INTO deployment_outbox (
  id, organization_id, batch_id, deployment_id, payload_json,
  status, attempts, last_error, created_at, dispatched_at
)
SELECT
  :outboxId,
  d.organization_id,
  d.batch_id,
  d.id,
  :payloadJson,
  'pending',
  0,
  'Deferred during maintenance window',
  :nowIso,
  NULL
FROM deployments d
WHERE d.id = :deploymentId
  AND d.organization_id = :organizationId
  AND d.status IN ('Queued', 'Retrying')
  AND d.lease_owner IS NULL
  AND (d.lease_expires_at IS NULL OR d.lease_expires_at <= :nowIso)
  AND NOT EXISTS (
    SELECT 1 FROM deployment_outbox o
    WHERE o.deployment_id = d.id AND o.status = 'pending'
  );
```

### 4.2 Exact Post-Batch Disposition & Existing-Schema Gap Identification

1. **Inspecting `DB.batch()` Result Metadata (`[PROPOSED]`):**
   - `depChanges = Number(results[0]?.meta?.changes ?? 0)`
   - `outboxUpdated = Number(results[1]?.meta?.changes ?? 0)`
   - `outboxInserted = Number(results[2]?.meta?.changes ?? 0)`
   - **If `depChanges === 1 && (outboxUpdated + outboxInserted) >= 1`:** Durable parking is committed in D1 -> **`msg.ack()`**!
   - **If `depChanges === 0`:** Zero rows in `deployments` matched parkable predicates (`outboxUpdated` and `outboxInserted` will also be `0` because `EXISTS` enforces identical predicates). Re-read `deployments`:
     - Terminal (`Success`/`Cancelled`/`Failed`) or missing -> **`msg.ack()`**.
     - Active unexpired lease (`Validating`/`Running` with `lease_expires_at > now`) -> State 1 (`defer` / bounded `retry`), **NO `ack()`**.
     - Expired exhausted lease (`attempt_count >= max_attempts`) -> State 3b (route to `recoverExpiredDeploymentLeases` -> `'Failed'` + `deployment_dlq`), then **`msg.ack()`**.
2. **Explicit Existing-Schema Invariant Gap (`migrations/0010_deployment_reliability.sql:16-31` `[EXISTING]`):**
   - While Statements `0–2` inside D1's serialized single-writer `DB.batch()` prevent duplicate `'pending'` outbox rows for any concurrent queue deliveries, `0010` defines **only** `idx_deploy_outbox_status` and `idx_deploy_outbox_batch` — it has **no** unique constraint preventing two `'pending'` outbox rows if two non-batched callers ever inserted separately.
   - **Exact Minimum Schema Change Recommended for `0039` (or dedicated migration):**
     ```sql
     CREATE UNIQUE INDEX IF NOT EXISTS idx_deploy_outbox_pending_unique
       ON deployment_outbox(deployment_id)
       WHERE status = 'pending';
     ```
     *(Pre-index migration step must verify/deduplicate any pre-existing duplicate `'pending'` rows in `deployment_outbox` before creating the partial unique index; `d1-bootstrap.ts:757-770` must match 1:1.)*
3. **Strategy B Step 4 Drain Alignment:** Because `DEPLOYMENT_LEASE_DURATION_MS = 120_000` (`120s`), Step 4's pre-DDL wait (`>= 45s` for OAuth) should explicitly poll `getDeploymentQueueHealth()` (`expiredLeaseCount`, active `Validating`/`Running` rows) up to `120s`–`150s` before Step 6 `--mode=migrate` DDL begins.

---

## 5. Queue Failure and DLQ Recovery Protocol

### 5.1 Failure Scenario Matrix (All 12 Required Scenarios)

| # | Scenario | Exact Behavior & Outcome (`[PROPOSED]` / `[EXISTING]` Anchors) | Message Preservation Guarantee |
| :-: | :--- | :--- | :--- |
| **1** | **D1 parking succeeds** | `DB.batch()` commits `deployments` + `deployment_outbox('pending')`; `depChanges === 1 && outboxChanges >= 1` verified -> **`msg.ack()`** called immediately. | **100% Durable in D1** (`max_retries = 3` never consumed). |
| **2** | **D1 parking fails due to temporary DDL lock** (e.g., brief Step 6 `0039` lock) | `DB.batch()` throws SQLite busy/lock error (`msg.ack()` **NOT** called). Handler catches error and calls **`msg.defer({ delaySeconds: 60 })`** (`LocalQueue`) or **`msg.retry({ delaySeconds: 90 })`** (`CF Queues`, bounded retry #1 of `max_retries = 3`). Next delivery after DDL commits parks cleanly (Scenario 1). | **Preserved** across transient locks within the bounded retry budget (`60–90s` > typical seconds-long DDL). |
| **3** | **D1 parking fails due to prolonged outage** (`outage > max_retries = 3` budget) | Handler never calls `msg.ack()`. Each delivery executes bounded `msg.retry({ delaySeconds: Math.min(900, 60 * Math.pow(3, attempt - 1)) })` (`~60s, 180s, 540s` ≈ `13 min` max). Once `max_retries = 3` exhausts while D1 stays down: CF moves message to `clareos-deploy-dlq` (if configured) or drops message (if unconfigured). **See §5.3 Explicit Limitation & Recovery:** Any deployment created via `createDeploymentBatch` STILL retains its `deployments` row (`Queued`/`Retrying`) in D1 (`0001`), so post-outage **`recoverSelfHostedDeploymentState(env)`** reclaims and re-dispatches it! | **Queue delivery NOT guaranteed once D1 outage exceeds CF retry budget** without DLQ consumer/external hold; **D1-persisted `deployments` jobs remain recoverable** via `recoverSelfHostedDeploymentState()` after D1 recovers. |
| **4** | **D1 returns ambiguous timeout after write may have committed** | Handler receives timeout/network error (`msg.ack()` **NOT** called) and calls `msg.retry({ delaySeconds: 60 })`. On redelivery: if first write actually committed, Statements `0–2` idempotently detect either existing `'pending'` outbox row (`Stmt 1` updates in-place, `Stmt 2` inserts `0` rows -> `msg.ack()`) or newer active/terminal state (`depChanges === 0` -> handles per State 1/5). | **100% Idempotent & Preserved** (`0` duplicate outbox rows, `0` lease corruption). |
| **5** | **Cloudflare Queue redelivers the same message** (at-least-once delivery or duplicate race) | If already parked (`State 6`), `Stmt 1` refreshes `'pending'` row (`0` new rows) and acks; if another worker concurrently claimed active lease (`State 1`/`7`), `depChanges === 0` leaves lease untouched and avoids `ack()`; if terminal (`State 5`), acks cleanly. | **Safe & Idempotent**; atomic CAS + `NOT EXISTS` prevents duplicate work. |
| **6** | **Retry budget is exhausted** (`attempt > max_retries = 3`) | Cloudflare Queues stops retrying the queue message and routes to `dead_letter_queue` (`clareos-deploy-dlq`) if bound, or drops the queue message if disabled. `LocalQueue` moves row to `local_queue_jobs.status = 'dead_letter'` (`queue-local.ts:368-375`). | Queue stops retrying; recovery shifts to CF DLQ replay (if configured) + D1 **`recoverSelfHostedDeploymentState()`** + **`deployment_dlq`** reconciliation. |
| **7** | **A message reaches the DLQ** | Distinguish **two DLQs** cleanly:<br>• **D1 `deployment_dlq` (`0011:15`)**: populated by `deployment-engine.ts:2023, 2170`, inspected via `GET /api/deployments/dlq` (`listDeploymentDlq`) and replayed via `POST /api/deployments/dlq/:id/replay` (`replayDeploymentDlqEntry`).<br>• **CF external `clareos-deploy-dlq` (`wrangler.toml:42`)**: **NO Worker consumer currently reads `clareos-deploy-dlq`!** Messages dead-lettered there due to prolonged D1 outage leave `deployments.status` stuck at `'Queued'`/`'Retrying'` in D1, so post-maintenance recovery **must** inspect CF DLQ metrics AND run `recoverSelfHostedDeploymentState()` (which detects `'Queued'`/`'Retrying'` with `lease_owner IS NULL` & no pending outbox) + move any `attempt_count >= max_attempts` expired jobs into D1 `deployment_dlq`. | **Recoverable** via `recoverSelfHostedDeploymentState()` + `replayDeploymentDlqEntry()`, plus optional `clareos-deploy-dlq` consumer addition. |
| **8** | **DLQ is not configured or unavailable** (e.g., `wrangler.toml:33-42` commented out / Free plan, or CF DLQ omitted) | If `DEPLOY_QUEUE` has no `dead_letter_queue`, CF Queue **permanently drops the queue message** after `max_retries = 3`. Because `createDeploymentBatch()` (`deployment-engine.ts:933-1012`) persisted `deployments` + `deployment_outbox` into D1 **before** dispatching, the job still exists in D1 `deployments` (`Queued`/`Retrying`) even though its outbox was marked `'dispatched'`! **Crucial:** `recoverPendingDeploymentOutbox()` alone (`WHERE status = 'pending'`) would miss it — **only `recoverSelfHostedDeploymentState()` (`:596-608`) recovers stranded `Queued`/`Retrying` rows!** | Queue message is lost, **but D1 `deployments` record survives** and is recovered by `recoverSelfHostedDeploymentState()` (except purely transient queue payloads with no D1 row). |
| **9** | **Maintenance lasts longer than configured retry budget (`> 3–13 min`)** | Handled **without** retry exhaustion whenever D1 is reachable (`Scenario 1`): messages park in `deployment_outbox('pending')` and `msg.ack()` removes them from CF Queue's active delivery counter, enabling **unbounded maintenance windows** with zero edits to `wrangler.toml` `max_retries = 3`. | **100% Durable** when D1 is up; `0` retry exhaustion. |
| **10** | **Maintenance ends while parked outbox entries remain** | Step 11 un-gate restores `CLAREOS_MAINTENANCE_MODE = "false"`. Operator immediately triggers `POST /api/deployments/outbox/recover` (and `recoverSelfHostedDeploymentState()` sweep) rather than waiting up to 15 minutes for `scheduled()` (`*/15` cron). `recoverPendingDeploymentOutbox()` drains `'pending'` rows (`ORDER BY created_at ASC LIMIT 100` in loops) back onto `DEPLOY_QUEUE`. | **Prompt, ordered replay** immediately on un-gate. |
| **11** | **Replay operation fails after some entries have been dispatched** | `recoverPendingDeploymentOutbox()` (`:421-532`) updates each outbox row from `'pending'` to `'dispatched'` per item (`:431`) and increments `attempts` (`< 10`, marking `'failed'` at `10` at `:440`) on `DEPLOY_QUEUE.send()` errors. If replay crashes mid-loop: already-dispatched rows have `status = 'dispatched'`; remaining rows stay `'pending'` for the next replay pass; if `DEPLOY_QUEUE.send()` succeeded just before crash leaving row `'pending'`, re-sending is safe because `processDeploymentJob()` acquires an atomic `lease_owner` lock (`:1182`). | **Partial-replay safe**: remaining `'pending'` rows resume cleanly; concurrent duplicates serialize safely on `deployments.lease_owner`. |
| **12** | **A deployment has already reached a terminal state before replay** | `recoverPendingDeploymentOutbox()` (`:493-503`) explicitly checks `if (!dep || dep.status === 'Success' || dep.status === 'Cancelled' || dep.status === 'Failed')` and updates `deployment_outbox` to `status = 'dispatched', last_error = NULL` **without** calling `dispatchOutboxEntry()` or creating a queue job. | **Zero duplicate executions** of completed/cancelled/failed deployments. |

### 5.2 Complete Durable Recovery Architecture & Strategy Selection

#### Comparison of Recovery Options

| Mechanism | Strengths | Weaknesses / Failure Modes | Verdict |
| :--- | :--- | :--- | :---: |
| **A. D1 `deployment_outbox` Parking Only (`0010`)** | Zero new tables; integrates with existing `recoverPendingDeploymentOutbox()`; holds indefinitely across maintenance when D1 is up. | `0010` lacks `UNIQUE(deployment_id) WHERE status='pending'`; `recoverPendingDeploymentOutbox()` skips stranded rows whose outbox was `'dispatched'` before a prolonged D1 outage + CF DLQ loss. | **Core building block (needs CAS + `recoverSelfHostedDeploymentState`)** |
| **B. Existing D1 `deployment_dlq` / CF `clareos-deploy-dlq` Only** | Replay UI/routes (`listDeploymentDlq`, `replayDeploymentDlqEntry`) exist in `deployments.ts:478-516`. | Treating normal maintenance deferral as failure pollutes operator DLQ alerts, forces manual replay per entry, and CF `clareos-deploy-dlq` lacks a Worker consumer today. | **Fallback audit/triage only — NOT primary maintenance path** |
| **C. Bounded Queue Retries (`msg.retry()`) Only** | Zero DB writes during maintenance. | Hard-capped at `max_retries = 3` (`~3–13 min`), causing dead-lettering or silent message drop on real migrations (`5–20+ min`). **Cannot hold messages indefinitely.** | **Rejected as primary; valid only as DDL-lock fallback** |
| **D. Dedicated New Maintenance Holding Table** | Custom unique constraints & status column. | Invents new DDL & recovery sweeps duplicating `deployment_outbox` + `recoverPendingDeploymentOutbox()`, adding migration risk inside `0039`. | **Unnecessary (current `0010` + `idx_deploy_outbox_pending_unique` suffices)** |
| **E. Hybrid Architecture (`LocalQueue.defer` + Atomic D1 Park-Before-`ack` + Bounded Retry DDL Fallback + `recoverSelfHostedDeploymentState` Un-Gate Sweep + DLQ Reconciliation)** | Preserves active leases (`§4`); zero `max_retries` burn during normal D1 maintenance; prevents duplicate outbox rows; recovers even stranded rows after outage/DLQ drop. | Requires prolonged D1 outage `> 13m` boundary awareness (see §5.3). | **CHOSEN AUTHORITATIVE DESIGN (`[PROPOSED]`)** |

#### Chosen End-to-End Protocol Rules (`[PROPOSED]`)
1. **Atomic D1 Parking:** Run `Statements 0–2` (`§4.1`) inside one `env.DB.batch([...])`.
2. **Strict Ack Ordering:** Call `msg.ack()` **only after** `depChanges === 1 && (outboxUpdated + outboxInserted) >= 1` (or verified terminal/missing state). Never `ack()` when D1 write failed or active unexpired lease is held.
3. **Idempotency Across Redelivery & Ambiguous Timeouts:** `Stmt 1` updates existing `'pending'` outbox rows in place; `Stmt 2` inserts only `WHERE NOT EXISTS (... status='pending')`; add `idx_deploy_outbox_pending_unique` in `0039`/bootstrap.
4. **Retry Exhaustion:** On D1 outage/DDL lock, use exponential bounded `msg.retry({ delaySeconds: Math.min(900, 60 * Math.pow(3, attempt - 1)) })` (`~13m` ceiling across 3 retries, explicitly bounded).
5. **Post-Maintenance Outbox + Stranded Recovery:** Immediately after `CLAREOS_MAINTENANCE_MODE = "false"`, run **both** `recoverPendingDeploymentOutbox(env)` (for parked `'pending'` rows) **and** `recoverSelfHostedDeploymentState(env)` (for expired leases + any `'Queued'`/`'Retrying'` rows whose CF Queue message was dropped or sent to CF DLQ during an outage), looping until `processed === 0`.
6. **Duplicate Dispatch Prevention:** `processDeploymentJob()` enforces atomic CAS on `deployments.lease_owner` + terminal check (`Success`/`Cancelled`). Note `inFlightOutboxRecovery` (`WeakMap`) is isolate-local, so multi-isolate calls rely on `processDeploymentJob()`'s D1 lease CAS to serialize execution.
7. **DLQ Inspection & Operator Intervention:** Check `getDeploymentQueueHealth()` (`outboxByStatus`, `deadLetterCount`, `expiredLeaseCount`) + Cloudflare Dashboard Queue DLQ depth (`clareos-deploy-dlq`). Any unresolved entries in D1 `deployment_dlq` require operator triage via `POST /api/deployments/dlq/:id/replay`.

### 5.3 Explicit Prolonged D1 Outage Limitation & Minimum Additional Mechanism

- **Explicit Limitation:** Because Cloudflare Queues limits `msg.retry()` to **`max_retries = 3`** (`wrangler.toml:41`), **the existing schema/Worker topology cannot guarantee queue-layer preservation of an in-flight `DeployQueueMessage` during a prolonged D1 unavailability lasting longer than the 3-attempt retry window** (`~3–13 min` depending on `delaySeconds`), because D1 cannot be written to park the message and CF Queues has no `defer()` API.
- **Minimum Additional Durable Mechanism Required for Zero-Drop Tolerance Under Prolonged D1 Outage:**
  1. Ensure **`recoverSelfHostedDeploymentState(env)`** (`deployment-engine.ts:570-650`) is invoked both by post-maintenance un-gate recovery and `scheduled()` cron (filtering safely by `created_at` / grace window so an in-flight freshly dispatched job isn't immediately double-dispatched before its first queue delivery!) — recovering all `createDeploymentBatch`-persisted `'Queued'`/`'Retrying'` rows even if CF Queue drops a message when DLQ is absent.
  2. Configure a **`clareos-deploy-dlq` queue consumer** in `wrangler.toml` (when Workers Paid queues are enabled) or a **secondary durable fallback buffer (e.g., R2/KV emergency DLQ key)** written only when `env.DB` throws repeated outage errors during maintenance, drained on recovery.

---

## 6. Transaction Rollback and Post-Batch Verification Distinction

### 6.1 Strict Architectural Boundary (`[EXISTING]` + `[PROPOSED]`)

| Layer | Component | Responsibility & Exact Mechanism | What It **CANNOT** Do |
| :--- | :--- | :--- | :--- |
| **Layer 1: Database-Enforced Atomicity** | • Worker `env.DB.batch()` / `LocalD1Database.batch()` (`BEGIN IMMEDIATE ... COMMIT`, `ROLLBACK` in `catch` at `src/runtime/d1-sqlite.ts:192-215`)<br>• Migration `0039` Triggers (`trg_oauth_confirm_commit_verifier_insert`, `trg_*_atomic_consume`, `trg_audit_logs_oauth_confirm_requires_claim`, `trg_*_quarantine_guard`, `9.2`–`9.4`) | • Enforces full all-or-nothing **ROLLBACK** via **`SELECT RAISE(ABORT, '...')`** on any missing `claim_id` in `'consume'` mode (`ATOMIC_COMMIT_CLAIM_ID_REQUIRED`), partial account/conn/link/audit write, missing terminal `[CONSUMED]`/`[QUARANTINED]`, or missing `audit_logs` binding (`B08-01`).<br>• Binds every statement `0..k` to one immutable `:commitNowIso` parameter and `claim_id = :claimId` (`<directClaimFence>` / `<brokerClaimFence + activeBrokerFence>`), plus `last_oauth_claim_id = :claimId` on all parent/junction writes.<br>• Permits `SELECT RAISE(IGNORE)` **solely** for: (a) valid terminal consume, (b) valid terminal quarantine, or (c) verified `0`-mutation lease loss (`0` partial rows anywhere, pending lease no longer live). | • **Cannot** roll back if triggers reach `RAISE(IGNORE)` after partial writes — hence `ATOMIC_COMMIT_CLAIM_ID_REQUIRED`, `<claimFence>`, and `last_oauth_claim_id` on `0..k-1` are mandatory invariants. |
| **Layer 2: Post-Batch Defensive Verification** | • `executeConfirmBatch()` in `src/worker/services/oauth-pending-claims.ts` (`[PROPOSED]`) | • Runs **after `db.batch()` has already returned `results` (already committed)**.<br>• Inspects `consumeChanges = results[k].meta?.changes ?? 0` and `totalPriorChanges = sum(results[0..k-1].meta?.changes ?? 0)`.<br>• Maps **`consumeChanges === 0 && totalPriorChanges === 0`** (a committed `0`-mutation transaction) safely to **`HTTP 409 OAUTH_CONFIRM_LEASE_LOST`**.<br>• Treats **`consumeChanges === 0 && totalPriorChanges > 0`** (or `consumeChanges === 1` with missing expected updates) as **`HTTP 500 ATOMIC_COMMIT_UNFENCED_PARTIAL_WRITE_DETECTED`** critical integrity failure. | • **NEVER performs database rollback!** Any claim that `if (consumeChanges === 0)` rolls back SQLite/D1 is **factually false**. Rollback happens **only** in Layer 1 on thrown `RAISE(ABORT)`. |

### 6.2 All 12 Required Transaction Scenarios (`[PROPOSED_NOT_IMPLEMENTED]`)

*(Distinguishing **Rolled-Back Failure** vs. **Committed Zero-Mutation No-Op** vs. **Post-Batch Integrity Error**)*

| # | Scenario | Transaction Category | DB Outcome & Rollback? | HTTP | Primary Enforcing Component(s) |
| :-: | :--- | :--- | :--- | :---: | :--- |
| **1** | **Successful direct confirmation** | Committed multi-table atomic write | Connection + account(s) + junction (`9.3` sets pointer) + `audit_logs` + pending `[CONSUMED]` (`commit_manifest_json`) committed; verifier `0` rows (`RAISE(IGNORE)`). **No rollback.** | **`200`/`201`** | `buildDirectConfirmBatch()` + `DB.batch()` + `trg_cf_oauth_pending_atomic_consume` + verifier + TS (`consumeChanges === 1`) |
| **2** | **Successful broker confirmation** | Committed multi-table atomic write | Direct primary link superseded if converting (`9.3` clears pointer) + broker account (`connection_origin='broker'`) + `audit_logs` + `broker_oauth_pending` `[CONSUMED]` committed; verifier `0` rows. **No rollback.** | **`200`/`201`** | `buildBrokerConfirmBatch()` + `<activeBrokerFence>` + `trg_broker_oauth_pending_atomic_consume` + TS (`consumeChanges === 1`) |
| **3** | **Stale claim before batch begins** (`claim_A` replaced by `claim_B`, `B6-b`) | **Successful 0-mutation transaction** *(no-op)* | `<claimFence>` (`p.claim_id = :claimA`) rejects `0..k`; `0` rows mutated; verifier sees `0` partial rows & non-matching lease -> `RAISE(IGNORE)` exits cleanly. `claim_B` intact. **No rollback needed (`0` writes).** | **`409` `OAUTH_CONFIRM_LEASE_LOST`** | `<claimFence>` (`0..k`) + verifier `RAISE(IGNORE)` + TS post-batch (`consumeChanges === 0 && totalPriorChanges === 0`) |
| **4** | **Lease expiry before batch begins** (`claim_expires_at <= commit_now_iso`, `B6-a`) | **Successful 0-mutation transaction** *(no-op)* | `<claimFence>` (`p.claim_expires_at > :commitNowIso`) rejects `0..k`; `0` rows mutated; verifier sees `0` partial rows & expired lease -> `RAISE(IGNORE)`. **No rollback needed (`0` writes).** | **`409` `OAUTH_CONFIRM_LEASE_LOST`** | `<claimFence>` (`0..k`) + verifier `RAISE(IGNORE)` + TS post-batch (`consumeChanges === 0 && totalPriorChanges === 0`) |
| **5** | **Lease expiry during batch execution** | • **5A (Clock crosses before single `:commitNowIso` sampled):** 0-mutation no-op (same as #4).<br>• **5B (Inside `DB.batch()`, immutable `:commitNowIso` used across `0..k`):** Either all `0..k` pass atomically at `:commitNowIso` (#1/#2) OR all fail (#4).<br>• **5C (Buggy split-timestamp mismatch where `0..k-1` wrote at `T1` and `stmt_k` checked `T2 > claim_expires_at`):** **Rolled-back failure!** | • **5A:** `0` mutations (`409`).<br>• **5B:** Atomic deterministic commit/no-op.<br>• **5C:** `stmt_k` writes `0` rows while `last_oauth_claim_id` exists -> **`RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_*_WITHOUT_CONSUME')`** rolls back `100%` of `0..k`! | **`409`** (5A) / **`200`** (5B) / **`500`** (5C) | Single immutable `:commitNowIso` across `0..k+1`; if violated (5C), Layer 1 verifier `RAISE(ABORT)` + `DB.batch()` `ROLLBACK` |
| **6** | **Missing terminal consume statement** (`stmt_k` omitted from batch) | **Rolled-back failure** | If prior writes occurred -> `ATOMIC_COMMIT_PARTIAL_*_WITHOUT_CONSUME`; if live claim with `0` partial writes -> `ATOMIC_COMMIT_TERMINAL_PENDING_TRANSITION_FAILED`. **`RAISE(ABORT)` -> Full `DB.batch()` rollback.** | **`500`** | Layer 1 `trg_oauth_confirm_commit_verifier_insert` (`RAISE(ABORT)`) + `DB.batch()` `ROLLBACK` |
| **7** | **Missing audit record** (`stmt_{k-1}` `audit_logs` omitted while `stmt_k` executes or `stmt_k` omitted) | **Rolled-back failure** | `trg_*_atomic_consume` (`B.0.6`) requires matching `audit_logs` row via `json_extract(commit_manifest_json, '$.auditLogId')` -> raises `ATOMIC_COMMIT_AUDIT_LOG_MISSING` (`RAISE(ABORT)`). **Full `DB.batch()` rollback (`0` committed rows).** | **`500`** | Layer 1 `trg_cf/broker_oauth_pending_atomic_consume` + `trg_oauth_confirm_commit_verifier_insert` (`RAISE(ABORT)`) |
| **8** | **Partial account mutation** (`cloudflare_accounts` mutated with `last_oauth_claim_id`, `stmt_k` omitted/`0` changes) | **Rolled-back failure** | Verifier detects `cloudflare_accounts.last_oauth_claim_id = NEW.claim_id` without terminal consume -> **`RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_ACCOUNT_WITHOUT_CONSUME')` -> Full rollback.** *(If synthetic bug bypassed both `last_oauth_claim_id` & verifier -> Layer 2 catches `totalPriorChanges > 0` -> `500`.)* | **`500`** | Layer 1 Verifier `RAISE(ABORT)` (primary); Layer 2 TS `totalPriorChanges > 0` (`ATOMIC_COMMIT_UNFENCED_PARTIAL_WRITE_DETECTED`) |
| **9** | **Partial connection mutation** (`cloudflare_oauth_connections` mutated, pending unconsumed) | **Rolled-back failure** | Verifier detects `cloudflare_oauth_connections.last_oauth_claim_id = NEW.claim_id` without terminal consume -> **`RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_CONN_WITHOUT_CONSUME')` -> Full rollback.** | **`500`** | Layer 1 Verifier `RAISE(ABORT)` + `DB.batch()` `ROLLBACK` |
| **10** | **Partial junction mutation** (`cloudflare_oauth_connection_accounts` mutated, pending unconsumed) | **Rolled-back failure** | Verifier detects `cloudflare_oauth_connection_accounts.last_oauth_claim_id = NEW.claim_id` without terminal consume -> **`RAISE(ABORT, 'ATOMIC_COMMIT_PARTIAL_LINK_WITHOUT_CONSUME')` -> Full rollback.** | **`500`** | Layer 1 Verifier `RAISE(ABORT)` + `DB.batch()` `ROLLBACK` |
| **11** | **Invalid `claim_id` in consume mode** (`NULL`, empty `''`, or non-matching `claim_id`) | • **11A (`NULL` / whitespace):** **Rolled-back failure.**<br>• **11B (Wrong `claim_id` with intact fence):** 0-mutation no-op.<br>• **11C (Wrong `claim_id` on unfenced audit/partial):** **Rolled-back failure / Post-batch error.** | • **11A:** First check in verifier fires **`RAISE(ABORT, 'ATOMIC_COMMIT_CLAIM_ID_REQUIRED')` -> Full rollback**.<br>• **11B:** `0` writes across `0..k` -> `409`.<br>• **11C:** `trg_audit_logs_oauth_confirm_requires_claim` / `PARTIAL_*` fires `RAISE(ABORT)` -> Full rollback (`500`). | **`500`** (11A/11C) / **`409`** (11B) | Layer 1 Verifier (`ATOMIC_COMMIT_CLAIM_ID_REQUIRED`) + `trg_audit_logs_oauth_confirm_requires_claim` + `DB.batch()` `ROLLBACK` |
| **12** | **Verifier trigger failure** (e.g., invalid `expected_mode` `CHECK`, missing `audit_log_id`, or `RAISE(ABORT)` inside `trg_oauth_confirm_commit_verifier_insert`) | **Rolled-back failure** | SQLite raises constraint/trigger abort on final statement `stmt_{k+1}` -> `LocalD1Database.batch()` `catch` executes `ROLLBACK` (Cloudflare `DB.batch()` aborts entire batch). **Zero partial writes from `0..k` survive.** | **`500`** | Layer 1 SQLite/D1 `batch()` atomicity + `trg_oauth_confirm_commit_verifier_insert` (`RAISE(ABORT)`) |

---

## 7. Complete Failure-Injection Test Matrix

*(Every Phase 1F-B test below has **`0` implementation files and `0` executions** today; all are mandatory for **`Gate B1`** unless marked `UNVERIFIED_REMOTE_RUNTIME` for `Gate B2`.)*

### 7.1 Deployment Lease Integrity Tests (`tests/phase1fb-maintenance-mode.test.ts`)

| Test ID | Scenario Verified | Status |
| :-: | :--- | :--- |
| **`TC-DPL-01`** | **Active foreign lease is never cleared:** Deployment in `'Running'` with `lease_owner = 'worker-A'`, `lease_expires_at = now + 90s`. Maintenance queue park runs -> `deployments` `status`, `lease_owner`, `lease_expires_at`, `queue_status` remain **100% untouched**; `0` `'pending'` outbox rows inserted; `msg.ack()` **not** called (`defer`/`retry` called). `DeploymentLeaseHeartbeat.renew()` on Worker A still succeeds! | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-DPL-02`** | **Active current-worker lease preserved:** Deployment actively held by current worker (`lease_owner = currentWorker`) while `CLAREOS_MAINTENANCE_MODE` flips `"true"` -> never forced to `'Queued'`, `lease_owner` intact, upload completes cleanly. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-DPL-03`** | **Expired retryable lease recovered safely (`attempt_count < max_attempts`):** Deployment in `'Validating'` with `lease_expires_at = now - 5s`, `attempt_count = 1`, `max_attempts = 3`. Maintenance park transitions to `status = 'Retrying'`, `queue_status = 'queued'`, `lease_owner = NULL`, `lease_expires_at = NULL`, creates `1` `'pending'` outbox row, and calls `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-DPL-04`** | **Expired exhausted lease dead-lettered (`attempt_count >= max_attempts`):** Deployment in `'Running'` with `lease_expires_at = now - 5s`, `attempt_count = 3`, `max_attempts = 3`. Maintenance handler does **not** re-park for retry; routes to `Failed` + `deployment_dlq` (`'dead_lettered'`) and acks cleanly. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-DPL-05`** | **Unowned `'Queued'`/`'Retrying'` deployment parked safely:** `lease_owner = NULL`, `status = 'Queued'`. Maintenance park commits `queue_status = 'queued'` + `1` `'pending'` outbox row (`attempts = 0`) and calls `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-DPL-06`** | **Terminal deployment (`Success`/`Cancelled`/`Failed`) never replayed:** Maintenance handler marks any obsolete `'pending'` outbox row `'dispatched'`, creates `0` new outbox rows, preserves terminal `deployments` fields, and calls `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-DPL-07`** | **Concurrent deliveries cannot overwrite newer deployment state:** Race between maintenance park and live worker claiming `processDeploymentJob()` (`Status -> 'Validating'`, `lease_owner = 'worker-B'`, `lease_expires_at = now + 120s`) -> parking `DB.batch()` yields `0` changes across `Stmt 0..2`, preserves `worker-B` lease, does **not** call `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-DPL-08`** | **Duplicate outbox insertion remains idempotent:** Deliver same queued message `3x` concurrently/sequentially during maintenance -> `SELECT COUNT(*) FROM deployment_outbox WHERE deployment_id = ? AND status = 'pending'` === **`1`** (also enforced by `idx_deploy_outbox_pending_unique`). | `PROPOSED_NOT_IMPLEMENTED` |

### 7.2 Queue Durability & Recovery Tests (`tests/phase1fb-maintenance-mode.test.ts` + Staging `Gate B2`)

| Test ID | Failure Scenario Verified | Status |
| :-: | :--- | :--- |
| **`TC-QDUR-01`** | **D1 park success followed by `msg.ack()`:** Verify exact call ordering (`DB.batch` resolves *before* `msg.ack()` invoked). | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-02`** | **D1 failure before commit (DDL lock simulation):** Mock `DB.batch` throwing `SQLITE_BUSY` -> `msg.ack()` **never** called; `LocalQueue` calls `defer({ delaySeconds: 60 })`; CF runtime mock calls `retry({ delaySeconds })`; subsequent retry parks cleanly. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-03`** | **Ambiguous D1 timeout after commit:** Mock `DB.batch` applying changes in SQLite then throwing timeout error -> `msg.ack()` not called; redelivery finds parked row (`State 6`), refreshes cleanly (`0` duplicate outbox rows), and `ack()`s. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-04`** | **Retry exhaustion & CF DLQ / D1 DLQ routing:** Simulate prolonged D1 outage exceeding `maxDeliveryAttempts = 3` in queue runtime -> `msg.ack()` never called; message moves to DLQ (`local_queue_jobs.status = 'dead_letter'` / CF DLQ mock); after D1 recovers, `recoverSelfHostedDeploymentState()` recovers the stranded `'Queued'` deployment cleanly. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-05`** | **DLQ unavailable (queue message dropped after `max_retries = 3`):** Simulate queue mock without DLQ dropping message on attempt 4 while D1 had original `deployments` row (`Queued`, outbox `'dispatched'`) -> `recoverSelfHostedDeploymentState()` detects stranded row and re-enqueues without duplication. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-06`** | **Prolonged maintenance (`> 20 min` simulated):** Under `LocalQueue` (`defer`) AND CF runtime mock (`park-then-ack`), `10+` messages held across simulated `20+ min` window -> `0` DLQ entries, `0` `max_retries` exhaustion, `100%` parked in `deployment_outbox`. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-07`** | **Partial outbox replay:** Seed `5` parked outbox rows; fail `DEPLOY_QUEUE.send` on item #3 -> items #1–2 marked `'dispatched'`, item #3 increments `attempts = 1` (`'pending'`), items #4–5 dispatched; second replay dispatches item #3 cleanly. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-08`** | **Duplicate replay (`recoverPendingDeploymentOutbox` called twice concurrently):** Two concurrent replays + queue redelivery -> atomic `deployments.lease_owner` ensures exactly **`1`** deployment execution (`attempt_count = 1`). | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-09`** | **Terminal deployment during replay:** Deployment cancelled/succeeded while outbox `'pending'` -> replay marks outbox `'dispatched'` with `0` `DEPLOY_QUEUE.send` calls. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-10`** | **Operator recovery after unrecoverable queue failure:** Verify `getDeploymentQueueHealth()` + `listDeploymentDlq()` + `replayDeploymentDlqEntry()` + `POST /api/deployments/outbox/recover` recover `'dead_lettered'`/`'failed'` deployments end-to-end with audit log. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-QDUR-11`** | **Live Cloudflare Queues & D1 DDL lock maintenance behavior on `clareos-staging`** (`Gate B2` live verification). | `UNVERIFIED_REMOTE_RUNTIME` |

### 7.3 Transaction Integrity Tests (`tests/phase1fb-pending-transactions.test.ts` + `B.0.8`)

| Test ID | Scenario Verified | Status |
| :-: | :--- | :--- |
| **`TC-TXN-01..10`** | All **10** Track A scenarios from `CORRECTION_AUDIT §2.3` (partial account, partial conn, partial link, `B1` orphan audit, live `stmt_k` fail, `claim_id IS NULL` in `'consume'` mode -> `ATOMIC_COMMIT_CLAIM_ID_REQUIRED`, `B6-a` expired `409`, `B6-b` stolen `409`, broker mid-probe revocation, quarantine partial failure rollback). | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-TXN-11`** | **Direct vs. Broker atomic confirmation parity:** Both `buildDirectConfirmBatch()` and `buildBrokerConfirmBatch()` succeed atomically with `consumeChanges === 1`, `[CONSUMED]` scrub, `commit_manifest_json`, `B08-01` exact audit claim binding, and `0` rows left in `oauth_confirm_commit_verifier`. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-TXN-12`** | **Split-timestamp / lease expiry during batch (`Scenario 5`):** Verify immutable single `:commitNowIso` parameter yields deterministic outcome; inject synthetic split-timestamp mismatch where `0..k-1` writes and `stmt_k` sees expired claim -> `RAISE(ABORT)` rolls back `100%` of `0..k` (`500`). | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-TXN-13`** | **Verifier trigger SQL error / `expected_mode` check failure (`Scenario 12`):** Constraint failure on `stmt_{k+1}` triggers `DB.batch()` `ROLLBACK` with `0` partial mutations surviving in D1. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-TXN-14`** | **Post-batch defensive partial-write detection (`totalPriorChanges > 0` with `consumeChanges === 0`):** Mocked `DB.batch()` result with `results[0].meta.changes = 1` and `results[k].meta.changes = 0` -> TypeScript throws `500 ATOMIC_COMMIT_UNFENCED_PARTIAL_WRITE_DETECTED` and **never** returns `409`. | `PROPOSED_NOT_IMPLEMENTED` |
| **`TC-REG-01..67`** | Existing `67` Vitest test suites (`oauth-redirect`, `cloudflare-oauth-*`, `cbiv-broker-hardening`, `f01-encryption`, `production-deploy-hardening`, `deployment-reliability-and-auth`, `f04-f05-deploy-atomicity`, etc.). | `EXISTING_NOT_EXECUTED` |

---

## 8. Cross-Track Integration & Exact Amendments to Existing Documents

### 8.1 Cross-Track Consistency Preservation (`[PROPOSED]` / `[EXISTING]`)

Every prior security and governance commitment remains **100% preserved**:
- **`17` D1 encrypted tables / `28` ciphertext+IV pairs / `2` transient KV prefixes (`mfa_pending`, `oauth_exchange`) / `7` `PairVerificationClassification` states** (`B.0.5`–`B.0.7` authoritative inventory).
- **`B08-01` Exact Audit-to-Claim Binding:** `(pendingTable, pendingId, organization_id, actor_user_id, claimId, commitEventId)` enforced by `trg_audit_logs_oauth_confirm_requires_claim` + `idx_audit_logs_oauth_confirm_claim`.
- **`B08-02` Disjoint Pre- vs. Post-Claim Quarantine:** `'PENDING_PAYLOAD_INVALID'` vs `'PENDING_POST_CLAIM_PAYLOAD_INVALID'` / `'PENDING_DECRYPT_FAILED'` enforced by unified `buildPendingQuarantineBatch()` + `trg_*_quarantine_guard`.
- **Direct vs. Broker Separation:** `connection_origin = 'broker'`, `broker_oauth_pending` (`scope_grant_status = 'unknown_omitted'`), `oauth_connection_id = NULL`, and Step 10 exclusion (`COALESCE(connection_origin, 'direct') != 'broker'`).
- **Shared Atomic Confirm + 3-Branch Refresh Lease:** `buildDirectConfirmBatch()`/`buildBrokerConfirmBatch()` (`30s`/`<8s` claims) and 3-branch `refreshOAuthTokenWithLease()` (`45s`/`15s`/`10s` + `12s`/`5s`/`8s`/`6s` timeouts).
- **Strategy B + Non-Circular Gates (`GA-06`–`GA-10`):** Pre-`0039` `T0` (`38`-migration artifact, `GA-09`), `/api/health` HTTP `200` (`maintenance: true`), Step 4 extended with active `120s` deployment lease drain verification, non-circular `Gate B1` -> `Gate B2` -> `Gate C` gates, `RemoteReconciliationDatabase` separation (`Step 10` non-transactional reclassification vs `Step 11` read-only + `GA-10` SQL FK checks), and isolated **`T8` Turnstile PR** (`src/worker/services/sites-apps-service.ts:1684`).

### 8.2 Exact Amendments Required in Both Existing Specification Documents

*(Neither document was edited during this read-only audit; apply these amendments verbatim or bind this Section as superseding authority before `Gate B1`.)*

#### A. Required Amendments to `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md`
1. **Track A (`:216, :399, :421, :432`):** Apply `CORRECTION_AUDIT §8.1` AND explicitly clarify at `:216` & `:432` that **Layer 1 DB rollback is performed strictly by SQLite/D1 via `RAISE(ABORT)` on invariant violation**, whereas TypeScript post-batch inspection (`consumeChanges === 0 && totalPriorChanges === 0`) **never executes rollback**—it only classifies an already-committed `0`-mutation no-op as `409 OAUTH_CONFIRM_LEASE_LOST` and fails closed (`500 ATOMIC_COMMIT_UNFENCED_PARTIAL_WRITE_DETECTED`) on `totalPriorChanges > 0`. Bind immutable single `:commitNowIso` across `0..k+1`.
2. **Track B (`:66, :144, :483`):** Apply `CORRECTION_AUDIT §8.2` (`RemoteReconciliationDatabase` without `.batch()`, separating from `TransactionalD1Database`, plus `TC-RMT-01..08`).
3. **Track C (`:36, :131-134, :431, :484`):** Replace `msg.retry({ delaySeconds: 60 })` loop with this final addendum's **§3–§5 Hybrid Protocol**:
   - Protect active unexpired deployment leases (`lease_expires_at > :nowIso`) unconditionally (never clear `lease_owner`/`lease_expires_at` or force `'Queued'`);
   - Park only unowned `'Queued'`/`'Retrying'` or expired retryable leases via atomic 3-stmt `DB.batch()` + `msg.ack()` **only after commit**;
   - Reclaim/dead-letter expired exhausted leases (`attempt_count >= max_attempts`) to `deployment_dlq`;
   - Add `idx_deploy_outbox_pending_unique` partial unique index (`WHERE status = 'pending'`) to `0039` + `d1-bootstrap.ts` (note Step 4 `120s` deployment lease drain check at `:466, :507, :510`);
   - Wire `recoverSelfHostedDeploymentState(env)` into post-maintenance un-gate recovery alongside `recoverPendingDeploymentOutbox(env)`.
4. **Track D (`:64, :145, :345`):** Apply `CORRECTION_AUDIT §8.4` (`Controlled, resumable, non-transactional-across-HTTP reconciliation` + strict write-scope & stop gates).

#### B. Required Amendments to `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md`
1. **Replace Broken Parking SQL at `:200-206` (Critical Bug Fix):**
   - **Delete** the unconditional `UPDATE deployments SET queue_status = 'queued', next_retry_at = NULL, lease_owner = NULL, lease_expires_at = NULL, status = CASE WHEN status IN ('Validating', 'Running') AND lease_owner IS NULL THEN 'Queued' ELSE status END` phrasing.
   - **Replace** verbatim with **§3 (7-state machine)** and **§4.1 (conditional 3-statement `DB.batch()` SQL)** of this final addendum (`WHERE ... lease_expires_at <= :nowIso`, preserving all live leases `lease_expires_at > :nowIso`, dead-lettering `attempt_count >= max_attempts`, never creating duplicate `'pending'` outbox rows, plus `idx_deploy_outbox_pending_unique`).
2. **Amend Unbounded-Duration & Prolonged-Outage Claims at `:207, :211, :281-283`:**
   - Replace `"unbounded with respect to queue retry exhaustion"` phrasing where D1 itself may be unavailable: explicitly add the **§5.3 prolonged D1 outage boundary** (`max_retries = 3`, exponential bounded backoff `60s -> 180s -> 540s` `~13m` max, `recoverSelfHostedDeploymentState()` post-outage recovery for D1-persisted `'Queued'`/`'Retrying'` jobs, and recommended `clareos-deploy-dlq` consumer / secondary fallback).
3. **Clarify `:73-89` (`executeConfirmBatch`):**
   - Explicitly add the heading note from **§6.1**: TypeScript `consumeChanges`/`totalPriorChanges` runs **post-commit** solely for defensive classification (`409` vs `500`) and **never performs rollback**.

---

## 9. Remaining Unverified Assumptions (`UNVERIFIED_REMOTE_RUNTIME`)

1. **`Gate B1` Local Suite Unbuilt & Unexecuted:** `0` `T0`–`T5` source/migration changes exist on disk; `0` new (`§7`) or existing (`67`) tests, `tsc --noEmit`, or builds ran in this pass.
2. **Cloudflare Queues Production Binding & DLQ Consumer Absence (`wrangler.toml:33-42`):** Whether staging/production enables Workers Paid `[[queues]]` (`clareos-deploy-queue` + `clareos-deploy-dlq`) or runs with `ALLOW_NON_DURABLE_QUEUE = "true"`, and exact CF runtime delivery delay under real D1 locks remain `UNVERIFIED_REMOTE_RUNTIME` until `Gate B2`.
3. **Remote D1 Trigger / `json_each()` / REST `/query` Latency:** Must be benchmarked on `clareos-db-staging` (`Gate B2`).
4. **Prolonged Multi-Minute D1 Outage Behavior Without External Queue DLQ Consumer:** Documented boundary (`§5.3`); queue-layer retention across D1 outages exceeding `max_retries = 3` requires an explicit `clareos-deploy-dlq` consumer or secondary durable buffer if strict queue-only guarantees beyond D1-backed `deployments` rows are required.

---

## 10. Explicit Non-Implementation Declaration

This audit was performed **100% READ-ONLY** against the certified Pre-`T0` workspace (`/app/applet`):
- **Zero** source files (`src/*`), **zero** scripts (`scripts/*`), **zero** config/server files (`wrangler.toml`, `server.ts`, `package.json`), and **zero** test files (`tests/*`) were created or modified.
- **Zero** migrations were created or modified (`migrations/` remains `0001`–`0038`, `38` files total).
- **`PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md`, `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md`, and all prior `PHASE_1F_*` reports and Pre-`T0` backups remain completely unmodified.**
- **Zero** SQL mutations, queue jobs, Vitest runs, typechecks, builds, or deployments were executed.
- **Sole File Created:** `PHASE_1F_B_T0_T5_FINAL_INTEGRITY_CORRECTION_AUDIT.md`.
