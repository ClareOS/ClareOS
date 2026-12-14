# ClareOS Phase 1F-B — Exhausted-Unowned Deployment State Correction Addendum

**Document Status:** Strictly Read-Only Specification Correction Addendum — **Audit & Design Specification Only (`0` Code, Migration, Test, or Config Changes Applied)**  
**Execution Mode:** `STRICTLY READ-ONLY` (`0` SQL queries, migrations, Vitest runs, typechecks, builds, or deployments executed; `ClareOS/auth` and `ClareOS/api` not accessed)  
**Deliverable Scope:** Sole new file created in this audit (`PHASE_1F_B_EXHAUSTED_UNOWNED_DEPLOYMENT_CORRECTION_ADDENDUM.md`)  
**Referenced Existing Specifications (Preserved Unmodified):**
- `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md`
- `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md`
- `PHASE_1F_B_T0_T5_FINAL_INTEGRITY_CORRECTION_AUDIT.md`

**Verified Schema & Runtime Baseline:**
- `migrations/0001_initial.sql:245-314` (`deployment_batches`, `deployments`, `deployment_attempts`)
- `migrations/0010_deployment_reliability.sql:16-31` (`deployment_outbox`)
- `migrations/0011_queue_leases_and_attempts.sql:3-32` (`deployments` lease columns, `deployment_dlq`)
- `migrations/0012_security_and_reliability_hardening.sql:25` (`deployments.cf_etag`)
- `src/worker/d1-bootstrap.ts:745-793` (`deployment_outbox`, `deployment_dlq` parity definitions)
- `src/worker/index.ts:306-360` (`handleQueueBatch`)
- `src/worker/services/deployment-engine.ts:11-184, 453-655, 1058-1248, 1900-2420`
- `src/runtime/d1-sqlite.ts:192-215` (`LocalD1Database.batch`) and `src/runtime/queue-local.ts:289-384` (`LocalQueue.defer` vs `retry`)

---

## 1. Exact Identified Defect

In `PHASE_1F_B_T0_T5_FINAL_INTEGRITY_CORRECTION_AUDIT.md`, the maintenance-parking state machine and SQL omit the retry-budget guard `attempt_count < max_attempts` on unowned `Queued` and `Retrying` deployments and lack an atomic terminal dead-lettering path for exhausted unowned rows:

1. **Missing Guard in `§4.1` Statement 0 (`:83-108`, specifically `:97-100`):**
   - The expired-lease branch (`Validating`/`Running`, `:102-107`) explicitly enforces `AND attempt_count < max_attempts`.
   - The unowned branch (`:97-100`) checks only:
     `status IN ('Queued', 'Retrying') AND lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso)`
     omitting **`AND attempt_count < max_attempts`**.
2. **Missing Guard in `§4.1` Statement 1 (`:112-125`, `:122-124`) & Statement 2 (`:129-153`, `:147-149`):**
   - Both outbox update and outbox insert `EXISTS` / `FROM deployments d` fences omit **`AND d.attempt_count < d.max_attempts`**.
3. **Incomplete State Machine in `§3` (`State 4`, `:64`):**
   - `State 4` classifies all unowned `'Queued'`/`'Retrying'` rows as `Can Park? = YES` regardless of `attempt_count` vs `max_attempts`, and defines no unowned-exhausted terminal state (`State 4b`) analogous to expired-exhausted `State 3b` (`:63`).
4. **Incomplete Post-Batch Exhausted Routing in `§4.2` (`:166`) & Existing `recoverExpiredDeploymentLeases()` (`deployment-engine.ts:2088-2099, 2149-2198`):**
   - When `depChanges === 0`, `§4.2` bullet 3 routes only expired-lease exhausted rows (`State 3b`) to `recoverExpiredDeploymentLeases()`.
   - Observed repository code (`deployment-engine.ts:2088-2099`) queries strictly `WHERE status IN ('Validating', 'Running')`, so an unowned exhausted `'Queued'` or `'Retrying'` row would be completely skipped, AND `recoverExpiredDeploymentLeases()` currently runs `UPDATE deployments`, `INSERT INTO deployment_dlq`, and `refreshBatchStatus()` as separate non-batched `.run()` statements (`:2149-2198`) rather than one atomic `DB.batch()`.
   - Furthermore, once parked into `deployment_outbox('pending')` by the defective Statement 0–2, post-maintenance `recoverPendingDeploymentOutbox()` (`:487-530`) checks only terminal status (`Success`/`Cancelled`/`Failed`) and active lease, **not** `attempt_count >= max_attempts`—allowing an exhausted unowned deployment to be parked, acknowledged, and dispatched again after maintenance.
5. **Inherited Supersession & Test Gaps (`§7.1 TC-DPL-05` `:271`; `§8.2` `:324-335`):**
   - `TC-DPL-05` does not separate retryable vs exhausted unowned `Queued`/`Retrying` rows, and `§8.2` binds the unguarded `§3`/`§4.1` clauses over `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` and `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md`.

---

## 2. Corrected Unowned Parking Predicate (Correction A)

An unowned deployment in `Queued` or `Retrying` state is eligible for maintenance parking into `deployment_outbox` (`status = 'pending'`) **if and only if ALL** of the following hold simultaneously inside the serialized `DB.batch()` snapshot at `:nowIso`:

1. **Identity & Tenant Ownership:** `id = :deploymentId AND organization_id = :organizationId` (`deployments.id`, `deployments.organization_id`, `0001:270-271`).
2. **Eligible Unowned Status:** `status IN ('Queued', 'Retrying')` (`0001:279`; `'Draft'`, `'Success'`, `'Cancelled'`, `'Failed'` are strictly excluded).
3. **No Active, Unexpired Lease:** `lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso)` (`0011:3-4`).
4. **Remaining Retry Budget (Added Requirement):** `attempt_count < max_attempts` (`0001:281-282`).

When paired with the expired-lease retryable branch (`status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso AND attempt_count < max_attempts`), **Statements P0, P1, and P2** (`§4.1`) preserve every existing invariant:
- **Active Unexpired Leases Untouched:** `lease_expires_at > :nowIso` never matches `Statement P0`, `P1`, or `P2`, even when `lease_owner` or `attempt_count` varies.
- **Idempotent Outbox Parking:** `Statement P1` updates an existing `'pending'` row in place (`attempts = 0`); `Statement P2` inserts at most one `'pending'` row only when `NOT EXISTS (SELECT 1 FROM deployment_outbox o WHERE o.deployment_id = d.id AND o.status = 'pending')`, reinforced at the schema level by proposed partial unique index `idx_deploy_outbox_pending_unique`.
- **Duplicate & Concurrent Delivery Safety:** Identical `d.attempt_count < d.max_attempts` fences on `Statement P1` and `Statement P2` prevent any partial or out-of-band outbox creation if `Statement P0` matched `0` rows (e.g., exhausted row, active lease, concurrent worker claim via `processDeploymentJob()`, or terminal state).

---

## 3. Exhausted-Unowned Terminal Path (Correction B)

When an unowned `Queued` or `Retrying` deployment satisfies:

```sql
id = :deploymentId
AND organization_id = :organizationId
AND status IN ('Queued', 'Retrying')
AND lease_owner IS NULL
AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso)
AND attempt_count >= max_attempts
```

(and symmetrically for expired leases: `status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso AND attempt_count >= max_attempts`), the system **must** execute the explicit terminal dead-lettering path defined below using **only existing verified tables, columns, and status values**:

1. **Zero Pending Outbox Insertion:** Must **not** insert a `'pending'` `deployment_outbox` row and must **not** reset or refresh a `'pending'` outbox row for retry.
2. **No Retry Parking:** Must **not** transition to `'Queued'`/`'Retrying'` or set `queue_status = 'queued'` or `next_retry_at`.
3. **Terminal `Failed` Transition (`deployments`, `0001:279`, `0011:3-7`):** Atomically sets:
   - `status = 'Failed'` *(existing `CHECK` value, `0001:279`)*
   - `queue_status = 'dead_lettered'` *(existing literal used at `deployment-engine.ts:1977, 2152`)*
   - `lease_owner = NULL`, `lease_expires_at = NULL`, `next_retry_at = NULL`
   - `last_error_at = :nowIso`, `completed_at = :nowIso`, `updated_at = :nowIso`
   - `error_code = CASE WHEN status IN ('Validating', 'Running') THEN 'LEASE_EXPIRED' ELSE 'MAX_ATTEMPTS_EXHAUSTED' END`
   - `error_message` set to an explicit non-secret deterministic message.
4. **Durable `deployment_dlq` Record (`0011:15-29`):** Atomically creates/updates the single durable row (`UNIQUE(deployment_id)` at `0011:28`) with all `NOT NULL` columns derived from `deployments` (`id`, `organization_id`, `deployment_id`, `batch_id`, `attempt_count`, `payload_json`, `status = 'dead_lettered'`, `created_at = :nowIso`) plus `error_code`, `error_message`, and cleared `replayed_at = NULL, replayed_by = NULL` on conflict.
5. **Atomic Execution Within `env.DB.batch()`:** Statements transitioning `deployments`, upserting `deployment_dlq`, closing any stale `'pending'` `deployment_outbox` row (`status = 'failed'`, valid under `0010:22`), and syncing `deployment_batches` (`0001:252-263`) execute inside **one** `env.DB.batch([...])` call (`BEGIN IMMEDIATE ... COMMIT`, rolling back on thrown error).
6. **Duplicate-Delivery Idempotency:** Because `Stmt T0` matches only `status IN ('Queued','Retrying','Validating','Running')` and `Stmt T1` fences on `d.status = 'Failed' AND d.completed_at = :nowIso AND d.updated_at = :nowIso` plus `ON CONFLICT(deployment_id) DO UPDATE ... WHERE deployment_dlq.status = 'replayed' OR deployment_dlq.created_at != excluded.created_at`:
   - Subsequent duplicate deliveries see `status = 'Failed'`, produce `0` writes across `T0–T3`, preserve the original `deployment_dlq` record and `created_at`, never revive `'Failed'` -> `'Queued'`, and never clobber a `'replayed'` row unless a genuinely new post-replay exhaustion transitioned `deployments` at `:nowIso`.
7. **Active-Lease Protection Remains Dominant:** On a worker's final allowed execution attempt (e.g., attempt `3` of `3`), `processDeploymentJob()` (`deployment-engine.ts:1184`) increments `attempt_count` to `max_attempts` **while holding an active unexpired lease** (`status IN ('Validating', 'Running') AND lease_expires_at > :nowIso`). Because `lease_expires_at > :nowIso` fails both the expired-lease fence and the unowned fence, live final-attempt executions are **never** falsely terminated or dead-lettered by maintenance handling.
8. **Null Lease Alone Never Grants Parking Eligibility:** An exhausted row (`attempt_count >= max_attempts`) with `lease_owner IS NULL` matches `0` rows in `Statements P0–P2` and is routed exclusively to the exhausted terminal path (`Statements T0–T3`).

---

## 4. Corrected SQL

All queries below use **exclusively** verified columns and constraints from `migrations/0001_initial.sql`, `0010_deployment_reliability.sql`, and `0011_queue_leases_and_attempts.sql`, bound to a single per-invocation UTC ISO-8601 timestamp `:nowIso = new Date().toISOString()`.

### 4.1 Non-Exhausted Maintenance Parking Batch (`Statements P0–P2`)

Execute inside `const parkResults = await env.DB.batch([stmtP0, stmtP1, stmtP2])`:

```sql
-- [PROPOSED] Statement P0: Conditionally park ONLY unowned non-exhausted Queued/Retrying rows
-- OR reclaim expired retryable leases. Exhausted rows (attempt_count >= max_attempts),
-- active unexpired leases (lease_expires_at > :nowIso), Drafts, and Terminal rows match 0 rows.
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
  AND attempt_count < max_attempts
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
    )
  );

-- [PROPOSED] Statement P1: Idempotently refresh an already-parked 'pending' outbox row
-- ONLY if Statement P0 left deployments in an eligible, non-exhausted, unowned Queued/Retrying state.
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
      AND d.attempt_count < d.max_attempts
  );

-- [PROPOSED] Statement P2: Insert 1 'pending' outbox row ONLY if none exists AND deployments
-- is confirmed eligible, non-exhausted, and unowned Queued/Retrying.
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
  AND d.attempt_count < d.max_attempts
  AND NOT EXISTS (
    SELECT 1 FROM deployment_outbox o
    WHERE o.deployment_id = d.id AND o.status = 'pending'
  );
```

*(Schema note: `:payloadJson` matches the existing `DeployQueueMessage` JSON payload stored by `createDeploymentBatch()` at `deployment-engine.ts:968-984`.)*

### 4.2 Atomic Exhausted Terminal & DLQ Transition Batch (`Statements T0–T3`)

Executed inside a single `const termResults = await env.DB.batch([stmtT0, stmtT1, stmtT2, stmtT3])` using one captured `:nowIso` (shared by both maintenance handling for exhausted rows and refactored `recoverExpiredDeploymentLeases()` / `recoverSelfHostedDeploymentState()`):

```sql
-- [PROPOSED] Statement T0: Atomically fail ONLY exhausted unowned Queued/Retrying rows
-- OR exhausted expired Validating/Running leases. Active unexpired leases (lease_expires_at > :nowIso),
-- non-exhausted rows (attempt_count < max_attempts), Drafts, and Terminal rows match 0 rows.
UPDATE deployments
SET status = 'Failed',
    queue_status = 'dead_lettered',
    lease_owner = NULL,
    lease_expires_at = NULL,
    last_error_at = :nowIso,
    next_retry_at = NULL,
    error_code = CASE
      WHEN status IN ('Validating', 'Running') THEN 'LEASE_EXPIRED'
      ELSE 'MAX_ATTEMPTS_EXHAUSTED'
    END,
    error_message = CASE
      WHEN status IN ('Validating', 'Running')
        THEN 'Worker lease expired after exhausting maximum retry attempts'
      ELSE 'Deployment exceeded maximum retry attempts without active worker lease'
    END,
    completed_at = :nowIso,
    updated_at = :nowIso
WHERE id = :deploymentId
  AND organization_id = :organizationId
  AND attempt_count >= max_attempts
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
    )
  );

-- [PROPOSED] Statement T1: Atomically upsert the single durable deployment_dlq entry
-- ONLY when Statement T0 transitioned this deployment at :nowIso (never inserts for active leases,
-- non-exhausted rows, or duplicate deliveries where completed_at != :nowIso).
-- ON CONFLICT WHERE prevents same-millisecond concurrent duplicates from modifying an already dead_lettered row.
INSERT INTO deployment_dlq (
  id, organization_id, deployment_id, batch_id, attempt_count,
  error_code, error_message, payload_json, status, created_at
)
SELECT
  :dlqId,
  d.organization_id,
  d.id,
  d.batch_id,
  d.attempt_count,
  d.error_code,
  d.error_message,
  :dlqPayloadJson,
  'dead_lettered',
  :nowIso
FROM deployments d
WHERE d.id = :deploymentId
  AND d.organization_id = :organizationId
  AND d.status = 'Failed'
  AND d.queue_status = 'dead_lettered'
  AND d.completed_at = :nowIso
  AND d.updated_at = :nowIso
  AND d.attempt_count >= d.max_attempts
ON CONFLICT(deployment_id) DO UPDATE SET
  attempt_count = excluded.attempt_count,
  error_code = excluded.error_code,
  error_message = excluded.error_message,
  payload_json = excluded.payload_json,
  status = 'dead_lettered',
  replayed_at = NULL,
  replayed_by = NULL,
  created_at = excluded.created_at
WHERE deployment_dlq.status = 'replayed'
   OR deployment_dlq.created_at != excluded.created_at;

-- [PROPOSED] Statement T2: Close any obsolete 'pending' outbox entry cleanly as 'failed'
-- (valid under 0010:22 CHECK (status IN ('pending', 'dispatched', 'failed'))) so it cannot be re-dispatched
-- and releases any partial unique index slot under idx_deploy_outbox_pending_unique.
UPDATE deployment_outbox
SET status = 'failed',
    last_error = COALESCE(
      (SELECT d.error_message FROM deployments d WHERE d.id = :deploymentId AND d.organization_id = :organizationId),
      'Deployment exceeded maximum retry attempts'
    )
WHERE deployment_id = :deploymentId
  AND organization_id = :organizationId
  AND status = 'pending'
  AND EXISTS (
    SELECT 1 FROM deployments d
    WHERE d.id = :deploymentId
      AND d.organization_id = :organizationId
      AND d.status = 'Failed'
  );

-- [PROPOSED] Statement T3: Atomically synchronize parent deployment_batches counts and status
-- inside the same SQLite BEGIN IMMEDIATE transaction whenever Statement T0 finalized the deployment at :nowIso.
UPDATE deployment_batches
SET succeeded_jobs = (
      SELECT COUNT(*) FROM deployments d2
      WHERE d2.batch_id = deployment_batches.id AND d2.status = 'Success'
    ),
    failed_jobs = (
      SELECT COUNT(*) FROM deployments d2
      WHERE d2.batch_id = deployment_batches.id AND d2.status = 'Failed'
    ),
    cancelled_jobs = (
      SELECT COUNT(*) FROM deployments d2
      WHERE d2.batch_id = deployment_batches.id AND d2.status = 'Cancelled'
    ),
    status = CASE
      WHEN (
        SELECT COUNT(*) FROM deployments d2
        WHERE d2.batch_id = deployment_batches.id
          AND d2.status NOT IN ('Success', 'Failed', 'Cancelled')
      ) > 0 THEN 'Running'
      WHEN (
        SELECT COUNT(*) FROM deployments d2
        WHERE d2.batch_id = deployment_batches.id
      ) = (
        SELECT COUNT(*) FROM deployments d2
        WHERE d2.batch_id = deployment_batches.id AND d2.status = 'Success'
      ) THEN 'Success'
      WHEN (
        SELECT COUNT(*) FROM deployments d2
        WHERE d2.batch_id = deployment_batches.id
      ) = (
        SELECT COUNT(*) FROM deployments d2
        WHERE d2.batch_id = deployment_batches.id AND d2.status = 'Cancelled'
      ) THEN 'Cancelled'
      WHEN (
        SELECT COUNT(*) FROM deployments d2
        WHERE d2.batch_id = deployment_batches.id
      ) = (
        SELECT COUNT(*) FROM deployments d2
        WHERE d2.batch_id = deployment_batches.id AND d2.status = 'Failed'
      ) THEN 'Failed'
      WHEN (
        SELECT COUNT(*) FROM deployments d2
        WHERE d2.batch_id = deployment_batches.id AND d2.status = 'Success'
      ) > 0 THEN 'Partial'
      ELSE 'Failed'
    END,
    completed_at = CASE
      WHEN (
        SELECT COUNT(*) FROM deployments d2
        WHERE d2.batch_id = deployment_batches.id
          AND d2.status NOT IN ('Success', 'Failed', 'Cancelled')
      ) = 0 THEN :nowIso
      ELSE completed_at
    END,
    updated_at = :nowIso
WHERE id = (
  SELECT d.batch_id FROM deployments d
  WHERE d.id = :deploymentId
    AND d.organization_id = :organizationId
    AND d.status = 'Failed'
    AND d.completed_at = :nowIso
    AND d.updated_at = :nowIso
);
```

### 4.3 Post-Batch Disposition & Routing Rules (`handleQueueBatch()` Maintenance Flow)

1. Run **Parking Batch (`Statements P0–P2`)**:
   - If `DB.batch()` throws (D1 unavailable / DDL lock / timeout): **do NOT call `msg.ack()`**. Call `msg.defer({ delaySeconds: 60 })` on `LocalQueue` or bounded `msg.retry({ delaySeconds: Math.min(900, 60 * Math.pow(3, attempt - 1)) })` on Cloudflare Queues.
   - If `depChanges === 1 && (outboxUpdated + outboxInserted) >= 1`: durable non-exhausted parking succeeded -> **`msg.ack()`**.
2. If `depChanges === 0`: Re-read `SELECT status, lease_owner, lease_expires_at, attempt_count, max_attempts FROM deployments WHERE id = ? AND organization_id = ?` (at fresh `checkNowIso = new Date().toISOString()`):
   - **Missing row (`!row`) or `'Draft'`:** Log warning (`0` outbox inserts, `0` DLQ writes, preserve `'Draft'` untouched) -> **`msg.ack()`**.
   - **Terminal (`status IN ('Success', 'Cancelled', 'Failed')`):** Close any stale `'pending'` `deployment_outbox` row for `deployment_id` (`status = 'dispatched'` for `Success`/`Cancelled` or `status = 'failed'` for `Failed`, `WHERE status = 'pending'`; `0` new `'pending'` inserts; `0` DLQ mutations) -> **`msg.ack()`**.
   - **Active unexpired lease (`status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at > checkNowIso`):** Preserve 100% untouched (even if `attempt_count >= max_attempts` on final live attempt!). **Do NOT call `ack()`** -> `msg.defer({ delaySeconds: remainingTtlSec })` (`LocalQueue`) or `msg.retry({ delaySeconds: Math.min(900, Math.max(15, remainingTtlSec)) })` (`CF Queues`).
   - **Exhausted unowned OR exhausted expired (`attempt_count >= max_attempts` AND `((status IN ('Queued', 'Retrying') AND lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= checkNowIso)) OR (status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= checkNowIso))`):**
     - Execute **Exhausted Terminal Batch (`Statements T0–T3`)**.
     - If `DB.batch()` throws: **do NOT call `msg.ack()`** -> `defer` / bounded `retry`.
     - If `termDepChanges === 1 && termDlqChanges === 1`: terminal transition + `deployment_dlq` record atomically committed -> **`msg.ack()`**.
     - If `termDepChanges === 0` (concurrent worker won race between re-read and batch): re-read `deployments`; if now terminal `'Success'|'Cancelled'|'Failed'`, **`msg.ack()`**; otherwise (`active lease` or newly reclaimed `'Retrying'`/`'Queued'`), **do NOT call `msg.ack()`** -> `defer` / bounded `retry`.
   - **Newly parkable (`attempt_count < max_attempts` race after an expired lease resolved or operator replayed right after `P0–P2`):** **Do NOT call `msg.ack()`** -> `defer` / bounded `retry` so the next delivery executes `Statements P0–P2` cleanly.

---

## 5. Complete State-Machine Branch Matrix (Correction C)

Every queue message received while `CLAREOS_MAINTENANCE_MODE = "true"` maps deterministically to one branch below:

| # | Branch / Condition | Eligibility (Park vs Terminal vs Hold) | Database Action (`deployments` / `deployment_batches`) | Outbox Action (`deployment_outbox`) | DLQ Action (`deployment_dlq`) | Queue `ack` / `retry` / `defer` Behavior | Expected Final Deployment State |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **Unowned `Queued`, `attempt_count < max_attempts`**<br>(`status = 'Queued' AND lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso)`) | **Eligible to Park** (`State 4a`) | `Stmt P0`: sets `queue_status = 'queued'`, `lease_owner = NULL`, `lease_expires_at = NULL`, `next_retry_at = NULL`, `updated_at = :nowIso` (retains `'Queued'`). | `Stmt P1`/`P2`: updates existing `'pending'` row (`attempts = 0`) OR inserts `1` `'pending'` row. | None (`0` writes). | **`msg.ack()` ONLY AFTER** `DB.batch()` commits (`depChanges === 1 && outboxChanges >= 1`). | `Queued` (`queue_status = 'queued'`, `1` `'pending'` outbox row for post-maintenance replay). |
| **2** | **Unowned `Queued`, `attempt_count >= max_attempts`**<br>(`status = 'Queued' AND lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso)`) | **Terminal Exhausted** (`State 4b` — **NOT parkable**) | `Stmt T0` & `T3`: atomically sets `status = 'Failed'`, `queue_status = 'dead_lettered'`, `error_code = 'MAX_ATTEMPTS_EXHAUSTED'`, `completed_at = :nowIso`; syncs `deployment_batches`. | `Stmt P1`/`P2` match `0` rows (**never** inserts `'pending'`); `Stmt T2` marks any stale `'pending'` row `'failed'`. | `Stmt T1`: atomically creates/updates `1` `deployment_dlq` row (`status = 'dead_lettered'`). | **`msg.ack()` ONLY AFTER** `termDepChanges === 1 && termDlqChanges === 1` committed (never parked for retry). | `Failed` (`queue_status = 'dead_lettered'`, durable `deployment_dlq` entry, `0` `'pending'` outbox rows). |
| **3** | **Unowned `Retrying`, `attempt_count < max_attempts`**<br>(`status = 'Retrying' AND lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso)`) | **Eligible to Park** (`State 4a`) | `Stmt P0`: sets `queue_status = 'queued'`, `lease_owner = NULL`, `lease_expires_at = NULL`, `next_retry_at = NULL`, `updated_at = :nowIso` (retains `'Retrying'`). | `Stmt P1`/`P2`: updates existing `'pending'` row (`attempts = 0`) OR inserts `1` `'pending'` row. | None (`0` writes). | **`msg.ack()` ONLY AFTER** `DB.batch()` commits (`depChanges === 1 && outboxChanges >= 1`). | `Retrying` (`queue_status = 'queued'`, `1` `'pending'` outbox row for post-maintenance replay). |
| **4** | **Unowned `Retrying`, `attempt_count >= max_attempts`**<br>(`status = 'Retrying' AND lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso)`) | **Terminal Exhausted** (`State 4b` — **NOT parkable**) | `Stmt T0` & `T3`: atomically sets `status = 'Failed'`, `queue_status = 'dead_lettered'`, `error_code = 'MAX_ATTEMPTS_EXHAUSTED'`, `completed_at = :nowIso`; syncs `deployment_batches`. | `Stmt P1`/`P2` match `0` rows (**never** inserts `'pending'`); `Stmt T2` marks any stale `'pending'` row `'failed'`. | `Stmt T1`: atomically creates/updates `1` `deployment_dlq` row (`status = 'dead_lettered'`). | **`msg.ack()` ONLY AFTER** `termDepChanges === 1 && termDlqChanges === 1` committed. | `Failed` (`queue_status = 'dead_lettered'`, durable `deployment_dlq` entry, `0` `'pending'` outbox rows). |
| **5** | **Expired lease, `attempt_count < max_attempts`**<br>(`status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso`) | **Eligible to Reclaim & Park** (`State 3a`) | `Stmt P0`: reclaims expired lease to `status = 'Retrying'`, `queue_status = 'queued'`, `lease_owner = NULL`, `lease_expires_at = NULL`, `next_retry_at = NULL`. | `Stmt P1`/`P2`: updates existing `'pending'` row OR inserts `1` `'pending'` row. | None (`0` writes). | **`msg.ack()` ONLY AFTER** `DB.batch()` commits (`depChanges === 1 && outboxChanges >= 1`). | `Retrying` (`lease_owner = NULL`, `1` `'pending'` outbox row for post-maintenance retry). |
| **6** | **Expired lease, `attempt_count >= max_attempts`**<br>(`status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso`) | **Terminal Exhausted** (`State 3b` — **NOT parkable**) | `Stmt T0` & `T3`: atomically sets `status = 'Failed'`, `queue_status = 'dead_lettered'`, `error_code = 'LEASE_EXPIRED'`, `lease_owner = NULL`, `lease_expires_at = NULL`, `completed_at = :nowIso`; syncs `deployment_batches`. | `Stmt P1`/`P2` match `0` rows (**never** inserts `'pending'`); `Stmt T2` marks any stale `'pending'` row `'failed'`. | `Stmt T1`: atomically creates/updates `1` `deployment_dlq` row (`status = 'dead_lettered'`). | **`msg.ack()` ONLY AFTER** `termDepChanges === 1 && termDlqChanges === 1` committed. | `Failed` (`queue_status = 'dead_lettered'`, durable `deployment_dlq` entry, `0` `'pending'` outbox rows). |
| **7** | **Active unexpired lease** (`status IN ('Validating', 'Running') AND lease_expires_at > :nowIso`, *both* `attempt_count < max_attempts` **and** final live attempt `attempt_count === max_attempts`) | **Hold / Protected** (`State 1` / `State 2` — neither park nor dead-letter) | **Zero mutations** (`P0` and `T0` both match `0` rows; live `lease_owner`, `lease_expires_at`, heartbeat remain 100% intact). | **Zero inserts or updates** (`0` `'pending'` outbox rows added). | **Zero DLQ writes** (live final attempt must not be prematurely dead-lettered). | **NO `msg.ack()`**; `LocalQueue`: `msg.defer({ delaySeconds: remainingTtlSec })`; `CF Queues`: `msg.retry({ delaySeconds: Math.min(900, Math.max(15, remainingTtlSec)) })`. | Remains `Validating`/`Running` under live worker until worker finishes `Success`/`Retrying`/`Failed` or lease expires. |
| **8** | **Duplicate delivery** *(already parked `'Queued'`/`'Retrying'`, OR already terminal `'Success'`/`'Cancelled'`/`'Failed'` with `deployment_dlq`)* | **Idempotent Re-Verify / Terminal Ack** (`State 5` / `State 6`) | If parkable non-exhausted: refreshes `updated_at` (`Stmt P0`). If terminal: **zero mutations** to `deployments` (`0` revivals; `T0` & `T1` match `0` rows). | If non-exhausted parked: `Stmt P1` refreshes `1` `'pending'` row (`0` new rows). If terminal: closes any stale `'pending'` row (`'dispatched'`/`'failed'`), `0` new `'pending'` rows. | **Zero mutations** (`deployment_dlq.created_at` & `'dead_lettered'`/`'replayed'` preserved). | **`msg.ack()`** once parked (`depChanges === 1`) or verified terminal (`'Success'`/`'Cancelled'`/`'Failed'`). | Unchanged: stays `Queued`/`Retrying` (`1` `'pending'` outbox) OR stays terminal (`Failed`/`Success`/`Cancelled`). |
| **9** | **Concurrent delivery** *(race with another consumer OR live `processDeploymentJob()` lease acquisition)* | **Serialized via SQLite `DB.batch()`** (`State 7`) | First writer wins via `BEGIN IMMEDIATE`: if live worker won (`Validating`/`Running`, `lease_expires_at > now`), loser sees `depChanges === 0`; if first writer transitioned to `Failed`, second sees `termDepChanges === 0` & `dlqChanges === 0`. | Loser inserts/updates `0` outbox rows (fenced on `EXISTS (...)` + `idx_deploy_outbox_pending_unique`). | At most `1` `deployment_dlq` transition (`UNIQUE(deployment_id)` + `completed_at = :nowIso` + `ON CONFLICT WHERE`). | Loser re-reads `deployments`: **`ack()`** only if already parked non-exhausted (`State 6` on re-run) or terminal; **NO `ack()`** (`defer`/`retry`) if Winner holds active lease. | Exact Winner state preserved (`Validating`/`Running` with active lease, parked `Queued`/`Retrying`, or terminal `Failed`). |
| **10** | **D1 unavailable before parking** *(pre-batch error, connection failure, or `DB.batch()` fails to start)* | **Fail-Closed Hold** | **Zero mutations committed** in D1. | **Zero outbox mutations**. | **Zero DLQ mutations**. | **NO `msg.ack()`**; `LocalQueue`: `msg.defer({ delaySeconds: 60 })`; `CF Queues`: bounded `msg.retry({ delaySeconds: Math.min(900, 60 * Math.pow(3, attempt - 1)) })` (`<= max_retries = 3`). | Remains unchanged in D1 (`Queued`/`Retrying`/`Validating`/`Running`); if outage `> max_retries = 3`, CF DLQ or post-outage `recoverSelfHostedDeploymentState` reconciles. |
| **11** | **D1 unavailable during transactional parking or terminal batch** *(SQLite busy/DDL lock, constraint abort, or post-commit ambiguous timeout)* | **Atomic Rollback or Ambiguous Reconcile** | • **Pre-commit SQL error/lock:** `BEGIN IMMEDIATE` rolls back `100%` (`0` partial `'Failed'` without DLQ, `0` outbox without park).<br>• **Ambiguous timeout after commit:** batch committed atomically in D1. | Rolled back completely on batch error; idempotently present (`1` `'pending'` or closed `'failed'`) if timeout occurred post-commit. | Rolled back completely on `T0–T3` error (no orphan `Failed` without DLQ); committed atomically if post-commit timeout. | **NO `msg.ack()`** on batch error/timeout -> `msg.defer({ delaySeconds: 60 })` / bounded `msg.retry(...)`. Redelivery hits Branch 8 (if committed) or re-runs `P0–P2`/`T0–T3` (if rolled back). | Atomic all-or-nothing: either unchanged pre-batch state (retried cleanly) or complete committed target state (`Queued`/`Retrying`+outbox OR `Failed`+DLQ). |

---

## 6. SQL, Transaction & Schema Capability Audit (Correction D)

### 6.1 Predicate & Invariant Verification Against Existing Schema

1. **Non-Exhausted Predicate Enforcement (`Statements P0–P2`):**
   - `attempt_count < max_attempts` appears on `Statement P0` and inside the `deployments d` subqueries of both `Statement P1` and `Statement P2`.
   - Under any row where `attempt_count >= max_attempts` (negative/zero `max_attempts` edge cases included), `P0`, `P1`, and `P2` each produce `0` changes.
2. **Exhausted Atomic Terminal & DLQ Transition (`Statements T0–T3`):**
   - Every mutated column matches existing DDL:
     - `deployments` (`0001:269-295`, `0011:3-7`): `status` (`'Failed'` valid in `CHECK`), `queue_status` (`'dead_lettered'`), `lease_owner`, `lease_expires_at`, `last_error_at`, `next_retry_at`, `error_code`, `error_message`, `completed_at`, `updated_at`.
     - `deployment_dlq` (`0011:15-29`): all `NOT NULL` columns supplied (`id`, `organization_id`, `deployment_id`, `batch_id`, `attempt_count`, `payload_json`, `status = 'dead_lettered'`, `created_at`), with `UNIQUE(deployment_id)` handled cleanly via `ON CONFLICT(deployment_id) DO UPDATE`.
     - `deployment_outbox` (`0010:16-27`): `status = 'failed'` valid in `CHECK (status IN ('pending', 'dispatched', 'failed'))`.
     - `deployment_batches` (`0001:245-264`): `succeeded_jobs`, `failed_jobs`, `cancelled_jobs`, `status` (using only valid values `'Running'`, `'Success'`, `'Cancelled'`, `'Failed'`, `'Partial'`), `completed_at`, `updated_at`.
3. **Zero `'pending'` Outbox Insertion in Exhausted Branch:**
   - `Statement P2` requires `d.attempt_count < d.max_attempts`; `Statements T0–T3` contain zero `INSERT INTO deployment_outbox` statements and close any existing `'pending'` row (`Stmt T2`: `SET status = 'failed'`).
   - Compatible with proposed partial unique index `idx_deploy_outbox_pending_unique ON deployment_outbox(deployment_id) WHERE status = 'pending'`: closing `'pending'` -> `'failed'` releases the partial unique index slot so any later manual operator DLQ replay (`retryDeploymentJob`) can insert a fresh `'pending'` outbox row cleanly without unique constraint collision.
4. **Active-Lease Preservation & Conditional Expired-Lease Handling:**
   - Both `P0` and `T0` strictly exclude `status IN ('Validating', 'Running') AND lease_expires_at > :nowIso`.
   - Expired leases (`lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso`) bifurcate cleanly: `attempt_count < max_attempts` -> `P0–P2` (`'Retrying'` + `'pending'` outbox); `attempt_count >= max_attempts` -> `T0–T3` (`'Failed'` + `deployment_dlq`).
5. **Duplicate & Concurrent Delivery Idempotency:**
   - All writes check `organization_id = :organizationId` and target `id = :deploymentId`.
   - `T1` fences on `d.completed_at = :nowIso AND d.updated_at = :nowIso` plus `ON CONFLICT(deployment_id) DO UPDATE ... WHERE deployment_dlq.status = 'replayed' OR deployment_dlq.created_at != excluded.created_at`, ensuring duplicate or same-millisecond concurrent deliveries neither duplicate `deployment_dlq` rows nor resurrect `'Failed'` rows.

### 6.2 Transaction Boundary & Honest Unresolved Schema/Runtime Capabilities

The following boundaries are verified directly in repository code and must **not** be overstated as existing database guarantees:

1. **`DB.batch()` Rollback Mechanics (`src/runtime/d1-sqlite.ts:192-215` & Worker `env.DB.batch()`):**
   - `LocalD1Database.batch()` executes `BEGIN IMMEDIATE ... COMMIT` and calls `ROLLBACK` inside `catch (err)` when any statement throws a SQL/constraint/trigger error. Cloudflare Worker `env.DB.batch()` executes the prepared statement array as a single SQLite transaction.
   - **Critical Distinction:** Neither `LocalD1Database.batch()` nor SQLite rolls back prior statements when a subsequent statement silently succeeds with `changes === 0`. Therefore, atomicity between `Stmt T0` and `Stmt T1` relies on:
     1. Pairing `T0–T3` inside a single `env.DB.batch()` call;
     2. Deriving `Stmt T1`'s values via `INSERT ... SELECT ... FROM deployments d` (guaranteeing any SQL/FK/constraint fault in `T1` throws and rolls back `T0`); and
     3. Post-batch TS verification requiring `termDepChanges === 1 && termDlqChanges === 1` before calling `msg.ack()`.
   - **Reported Missing Schema-Level Trigger Capability (`0001`–`0038`):** The existing schema (`migrations/0001`–`0038`) contains **no** SQLite trigger or commit-verifier table enforcing at the database engine level that any transition of `deployments.status` to `'Failed'` (when `queue_status = 'dead_lettered'`) *must* commit a `deployment_dlq` row—so if a buggy caller outside `T0–T3` runs a standalone `UPDATE deployments SET status = 'Failed'` (or omits `T1` from a batch), SQLite itself will not automatically `RAISE(ABORT)`.
2. **Existing `recoverExpiredDeploymentLeases()` Is Currently Non-Atomic (`deployment-engine.ts:2149-2198`):**
   - Existing `recoverExpiredDeploymentLeases()` performs `UPDATE deployments`, `INSERT INTO deployment_dlq`, and `refreshBatchStatus()` as **three sequential `.run()` calls**, not `DB.batch()`, and excludes `'Queued'`/`'Retrying'`. Routing exhausted jobs to the *unmodified* `recoverExpiredDeploymentLeases()` would break atomicity and miss unowned exhausted rows. During implementation, both `handleQueueBatch()` and `recoverExpiredDeploymentLeases()`/`recoverSelfHostedDeploymentState()` **must** invoke a shared atomic `DB.batch()` transition (`Statements T0–T3`).
3. **Existing `deployment_outbox` Lacks `idx_deploy_outbox_pending_unique` Pre-`0039` (`0010:16-31`):**
   - Until migration `0039` creates `idx_deploy_outbox_pending_unique`, DB-level uniqueness on `'pending'` outbox rows is enforced by `Statements P0–P2`'s serialized `DB.batch()` `WHERE NOT EXISTS` check rather than a partial unique index.
4. **Remote D1 HTTP `/query` (`RemoteD1HttpAdapter`) Is Non-Transactional Across Statements:**
   - Remote REST `/query` calls do not share a multi-statement `BEGIN IMMEDIATE` transaction; however, `handleQueueBatch()` executes strictly inside the Worker/local runtime against `env.DB` (`TransactionalD1Database` / `LocalD1Database`), never `RemoteD1HttpAdapter`.
5. **`deployments.logs_json` Append Constraint in Blind SQL `UPDATE`:**
   - Existing `deployment-engine.ts` appends structured log lines to `logs_json` in TypeScript (`read -> appendLog -> write`). Updating `error_code`, `error_message`, `last_error_at`, `completed_at`, and `updated_at` in `Stmt T0` preserves all existing `logs_json` history without a pre-read race, whereas SQL `json_insert(..., '$[#]', ...)` behavior on remote Cloudflare D1 remains `UNVERIFIED_REMOTE_RUNTIME` until `Gate B2` (so blind `Stmt T0` should preserve `logs_json` untouched rather than risking malformed JSON writes).

---

## 7. Proposed Acceptance Tests (`EXH-01` through `EXH-10`)

*All 10 scenarios below are **`PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED`** (`0` test files written and `0` tests executed in this read-only audit; target suite: `tests/phase1fb-maintenance-mode.test.ts` for `Gate B1`).*

| Test ID | Scenario & Preconditions | Required Assertions | Status |
| :-: | :--- | :--- | :---: |
| **`EXH-01`** | **Unowned `Queued`, attempts remaining:** `deployments` row has `status = 'Queued'`, `lease_owner = NULL`, `lease_expires_at = NULL`, `attempt_count = 0`, `max_attempts = 3`. Maintenance mode `"true"`. | `Statements P0–P2` commit `queue_status = 'queued'`, preserve `status = 'Queued'`, insert `1` `'pending'` `deployment_outbox` row (`attempts = 0`), `0` `deployment_dlq` rows, and invoke `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |
| **`EXH-02`** | **Unowned `Retrying`, attempts remaining:** `deployments` row has `status = 'Retrying'`, `lease_owner = NULL`, `lease_expires_at = NULL`, `attempt_count = 2`, `max_attempts = 3`. Maintenance mode `"true"`. | `Statements P0–P2` commit `queue_status = 'queued'`, preserve `status = 'Retrying'`, ensure exactly `1` `'pending'` `deployment_outbox` row exists, `0` `deployment_dlq` rows, and invoke `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |
| **`EXH-03`** | **Unowned `Queued`, exhausted (`attempt_count >= max_attempts`):** `deployments` row has `status = 'Queued'`, `lease_owner = NULL`, `lease_expires_at = NULL`, `attempt_count = 3`, `max_attempts = 3`. Maintenance mode `"true"`. | `P0–P2` match `0` rows; `T0–T3` atomically commit `deployments.status = 'Failed'`, `queue_status = 'dead_lettered'`, `error_code = 'MAX_ATTEMPTS_EXHAUSTED'`, `1` `deployment_dlq` row (`status = 'dead_lettered'`), sync `deployment_batches`, leave `0` `'pending'` outbox rows, and call `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |
| **`EXH-04`** | **Unowned `Retrying`, exhausted with pre-existing `'pending'` outbox row:** `deployments` has `status = 'Retrying'`, `lease_owner = NULL`, `attempt_count = 3`, `max_attempts = 3`, plus `1` stale `'pending'` row in `deployment_outbox`. | `P0–P2` match `0` rows; `T0–T3` transition `deployments` to `'Failed'`/`'dead_lettered'`, upsert `1` `deployment_dlq` row, close stale outbox row to `status = 'failed'` (`0` `'pending'` rows remain), and call `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |
| **`EXH-05`** | **Expired lease, exhausted (`Validating`/`Running`):** `deployments` has `status = 'Running'`, `lease_owner = 'worker-dead'`, `lease_expires_at = now - 10s`, `attempt_count = 3`, `max_attempts = 3`. | `P0–P2` match `0` rows; `T0–T3` clear `lease_owner`/`lease_expires_at`, set `status = 'Failed'`, `queue_status = 'dead_lettered'`, `error_code = 'LEASE_EXPIRED'`, insert `1` `deployment_dlq` row (`'dead_lettered'`), leave `0` `'pending'` outbox rows, and call `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |
| **`EXH-06`** | **Active unexpired lease on final attempt (`attempt_count === max_attempts`):** `deployments` has `status = 'Running'`, `lease_owner = 'worker-live'`, `lease_expires_at = now + 90s`, `attempt_count = 3`, `max_attempts = 3`. | Neither `P0–P2` nor `T0–T3` matches (`0` changes); `deployments`, `lease_owner`, and `lease_expires_at` stay 100% untouched; `0` `'pending'` outbox inserts; `0` `deployment_dlq` rows; `msg.ack()` **not** called (`defer`/`retry` called); `DeploymentLeaseHeartbeat.renew()` still succeeds. | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |
| **`EXH-07`** | **Duplicate deliveries of exhausted unowned deployment:** Deliver identical queue message `3x` (sequentially and within the same millisecond `nowIso`) for exhausted `Queued` (`3/3`) deployment. | Exactly `1` `deployment_dlq` row exists (`UNIQUE(deployment_id)`), original `created_at` and `status = 'dead_lettered'` remain intact on deliveries 2 & 3, `0` `'pending'` outbox rows exist, `deployments` never revives from `'Failed'`, and all deliveries `ack()` cleanly. | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |
| **`EXH-08`** | **Concurrent race between `processDeploymentJob()` lease acquisition and maintenance handler:** Worker acquires lease on `Retrying` (`2/3` -> `Validating`, `attempt_count = 3`, `lease_owner = 'worker-B'`, `lease_expires_at = now + 120s`) concurrently with maintenance handling. | Loser batch (`P0–P2` or `T0–T3`) records `0` changes on `deployments`, `deployment_dlq`, and `deployment_outbox`; `worker-B`'s active lease remains intact; loser calls `defer`/`retry` (**not** `msg.ack()`). | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |
| **`EXH-09`** | **Atomic rollback on D1 fault inside exhausted `T0–T3` batch:** Inject SQL/constraint fault into `Stmt T1` (`deployment_dlq` insert) during exhausted unowned handling, then deliver retry cleanly. | On failed attempt: `LocalD1Database.batch()` executes `ROLLBACK`; `deployments.status` remains `'Queued'`/`'Retrying'` (never orphaned `'Failed'` without `deployment_dlq`); `msg.ack()` is **not** called (`defer`/`retry` called). On subsequent clean retry: `T0–T3` commits both `Failed` and `deployment_dlq`, then calls `msg.ack()`. | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |
| **`EXH-10`** | **Full maintenance drain + un-gate recovery with mixed exhausted & retryable jobs:** Seed batch with `A` (`Queued 0/3`), `B` (`Queued 3/3`), `C` (`Retrying 3/3`), `D` (`Running` expired `3/3`), `E` (`Validating` active unexpired `3/3`), then run maintenance queue drain, flip `CLAREOS_MAINTENANCE_MODE = "false"`, and execute `recoverPendingDeploymentOutbox` + `recoverSelfHostedDeploymentState`. | `A` parks and executes once after un-gate; `B`, `C`, `D` remain `'Failed'` in `deployment_dlq` with `0` executions and `0` `'pending'` outbox rows; `E` completes normally without premature termination. `B`/`C`/`D` execute **only** if an operator explicitly invokes `replayDeploymentDlqEntry()`. | `PROPOSED_NOT_IMPLEMENTED_NOT_EXECUTED` |

---

## 8. Remaining Limitations & Unresolved Questions

1. **All Code & Tests Remain Unimplemented and Unexecuted:** `T0`–`T5` implementation changes and `EXH-01`..`EXH-10` / `TC-DPL-*` / `TC-QDUR-*` tests do not exist on disk yet; `Gate B1` and `Gate B2` remain unverified.
2. **Required Refactor of Existing `recoverExpiredDeploymentLeases()` (`deployment-engine.ts:2149-2198`):** Existing code uses sequential `.run()` calls instead of `DB.batch()` and omits `'Queued'`/`'Retrying'`. Implementation must consolidate exhausted recovery onto the shared `Statements T0–T3` `DB.batch()` path so non-maintenance scheduled/startup recovery shares the identical atomicity invariant.
3. **Absence of Engine-Level `deployments -> deployment_dlq` Trigger in `0001`–`0038`:** Any future caller outside `Statements T0–T3` that sets `deployments.status = 'Failed'` directly without pairing `deployment_dlq` is not automatically rejected by a SQL trigger in the current 38-migration schema.
4. **Prolonged D1 Outage Beyond `max_retries = 3` (`~3–13 min`):** Preserved explicitly from `PHASE_1F_B_T0_T5_FINAL_INTEGRITY_CORRECTION_AUDIT.md §5.3`: while D1 itself is unreachable past Cloudflare Queue's retry budget (`wrangler.toml:41`), queue delivery depends on `clareos-deploy-dlq` (no consumer today) or post-outage `recoverSelfHostedDeploymentState()` recovery (plus an unowned-exhausted sweep once D1 returns).
5. **Pre-`0039` vs Post-`0039` Window for `idx_deploy_outbox_pending_unique`:** Under `GA-09`, Step 2 deploys `T0` on top of the 38-migration schema before `0039` creates `idx_deploy_outbox_pending_unique`, so Step 2–6 relies on `Statements P0–P2` `DB.batch()` `WHERE NOT EXISTS` serialization until Step 6 applies `0039`.
6. **`deployment_batches` Concurrent Updates & `logs_json` Fidelity:** Confirm in `Gate B1` tests that SQLite `Statement T3` matches `refreshBatchStatus()` across all batch edge cases (`0` jobs, mixed `Success`/`Failed`/`Cancelled`, `Partial`), and decide whether an additional read-before-write or safe SQL log append for `logs_json` is needed (without weakening blind CAS atomicity).

---

## 9. Exact Supersession Instructions

This addendum **amends and supersedes** the conflicting or incomplete clauses below **without modifying any existing file on disk**:

1. **Supersedes in `PHASE_1F_B_T0_T5_FINAL_INTEGRITY_CORRECTION_AUDIT.md`:**
   - **§1 Item 1 (`:29`):** Amend the unowned parking predicate description to include `AND attempt_count < max_attempts`, and add the unowned-exhausted atomic `DB.batch()` dead-lettering path (`Statements T0–T3`).
   - **§3 (`:58-68`):**
     - Split **`State 4` (`:64`)** into **`State 4a` (Unowned non-exhausted `Queued`/`Retrying`, `attempt_count < max_attempts` -> park)** and **`State 4b` (Unowned exhausted `Queued`/`Retrying`, `attempt_count >= max_attempts` -> atomic `Failed` + `deployment_dlq`, never park)**.
     - Clarify **`State 1` & `State 2` (`:60-61`)** and **`State 3b` (`:63`)** per `§5` Branches 6–7 of this addendum (active unexpired lease protects final live attempt `attempt_count === max_attempts`; expired exhausted leases use atomic `Statements T0–T3` rather than unbatched `recoverExpiredDeploymentLeases()`).
   - **§4.1 (`:79-154`):** **Delete and replace verbatim** `Statement 0`, `Statement 1`, and `Statement 2` with **`§4.1 Statements P0–P2`** of this addendum (adding `attempt_count < max_attempts` / `d.attempt_count < d.max_attempts` to all three statements), and append **`§4.2 Statements T0–T3`** as mandatory implementation SQL.
   - **§4.2 (`:158-166`):** **Replace** post-batch re-read routing with **`§4.3`** of this addendum so both unowned exhausted (`Queued`/`Retrying`) and expired exhausted (`Validating`/`Running`) rows route through atomic `Statements T0–T3`.
   - **§7.1 (`:263-275`):** **Expand** `TC-DPL-04` and `TC-DPL-05` with mandatory scenarios **`EXH-01` through `EXH-10`** (`§7` of this addendum).
   - **§8.2 (`:324-335`):** **Bind** this addendum's `§4` and `§5` wherever `§8.2.A.3` and `§8.2.B.1` reference `§3` and `§4.1` of `FINAL_INTEGRITY_CORRECTION_AUDIT.md`.

2. **Supersedes in `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md`:**
   - **§4.3 (`:200-207`)** *(previously superseded by `FINAL_INTEGRITY_CORRECTION_AUDIT.md §8.2.B.1`)*: Now superseded cleanly by **`§4` and `§5`** of this addendum.

3. **Supersedes in `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md`:**
   - **§3.1.2 (`queue` handler `:131-134`)** and **`§7.1` (`TC-MNT-01..04 :431`)**: Bound by `FINAL_INTEGRITY_CORRECTION_AUDIT.md §8.2.A.3` **as amended by `§4`, `§5`, and `§7` (`EXH-01`..`EXH-10`) of this addendum**.

4. **Preservation Declaration:** `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md`, `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md`, `PHASE_1F_B_T0_T5_FINAL_INTEGRITY_CORRECTION_AUDIT.md`, all `0001`–`0038` migrations, the certified Pre-`T0` baseline, and all source/test/config files remain **completely unmodified**.
