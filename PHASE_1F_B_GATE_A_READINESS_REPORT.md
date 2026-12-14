# ClareOS Phase 1F-B — Gate A Final Pre-Implementation Readiness Report

**Audit Mode:** `STRICTLY READ-ONLY — NO IMPLEMENTATION AUTHORIZED`  
**Audit Date (UTC):** `2026-12-14`  
**Workspace Audited:** `/app/applet`  
**Deliverable:** `/PHASE_1F_B_GATE_A_READINESS_REPORT.md` *(sole file created in this verification pass)*  

---

## 1. Executive Summary & Gate A Verdict

### Gate A Verdict: **`CONDITIONAL — BLOCKERS MUST BE RESOLVED`**

The Phase 1F-B technical design chain across all four authoritative specification documents is **complete, coherent, and reconciled** (including the `Exhausted-Unowned Deployment State Correction Addendum §9` supersession rules), and the ClareOS application codebase (`src/`, `migrations/0001`–`0038`, `scripts/`, `tests/`) exhibits **zero T0–T5 implementation drift** and **100% SHA-256 parity** across all 38 migrations.

**However, actual disk verification surfaced two immediate operational blockers that forbid starting `T0` edits until resolved:**

1. **Certified Pre-`T0` Baseline Archive Wiped From Ephemeral `/tmp` Storage (No Rollback Snapshot on Disk):**  
   `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/` and `/tmp/clareos-exports/` documented in `PHASE_1F_B_PRE_T0_BASELINE_CERTIFICATION.md` and `PHASE_1F_B_EXTERNAL_BASELINE_EXPORT_REPORT.md` **no longer exist on disk**. Container rehydration at `2026-12-14T18:27–18:28Z` reset container-ephemeral `/tmp` and reinitialized `.data/`. Because `.git` is also absent in `/app/applet`, there is currently **zero local Pre-`T0` rollback tarball, `SHA256SUMS`, or SQLite backup** on disk.
2. **Exact Bun Lockfile (`bun.lock`) Drift on Container Reboot + Host ZIP Export Omission:**  
   `/app/applet/bun.lock` was regenerated on container boot at `2026-12-14T18:28:42Z` (`65s` after `package.json` hydrated at `18:27:37Z`) with SHA-256 **`bf8f31a12960e348bbaab368ba20ab208952ee0dad962c078d9121e399bad47f`**, which **differs** from the prior certified baseline SHA-256 **`0011ce1978168b4cf00810f5bc806a8b7e8f2f61ff88cf5cc8325caa29b82d90`** (`16:14:52Z`). Host-exported ZIP snapshots omit `bun.lock`, zero fallback lockfiles exist, `package.json` omits `"packageManager"` / `"engines"`, and all four CI workflows strictly require `bun install --frozen-lockfile`.

> **Stop Condition:** Gate A approval **may** ratify the design baseline (`T0`–`T5`), **subject to resolving the Pre-`T0` baseline capture (`Sub-Approval A.1`) and reconciling `bun.lock` against upstream `ClareOS/ClareOS` before editing any source files**. No implementation (`T0`–`T5`), Migration `0039`, test execution, build, `bun.lock` regeneration, or deployment is authorized by this report.

---

## 2. Authoritative Specification Chain & Supersession Verification

All four authoritative specification documents exist on disk and match the stated precedence hierarchy (in ascending order of authority):

| Order | Document Path | File Size (Verified) | Authority / Supersession Role |
| :---: | :--- | ---: | :--- |
| **1** | `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` | `93,062 B` | Base `T0`–`T5` blueprint (`B.0.4`–`B.0.8` + `GA-01`–`GA-10` + `2.1`/`2.2` file map). |
| **2** | `PHASE_1F_B_T0_T5_SPECIFICATION_CORRECTION_AUDIT.md` | `53,133 B` | Establishes `RAISE(ABORT)` vs `RAISE(IGNORE)` (`Track A`), `RemoteReconciliationDatabase` separation (`Track B`), D1 outbox parking (`Track C`), and Step 10 classification (`Track D`). |
| **3** | `PHASE_1F_B_T0_T5_FINAL_INTEGRITY_CORRECTION_AUDIT.md` | `60,777 B` | Fixes active `120s` deployment lease corruption (`§3`/`§4`), models all 12 queue failure modes (`§5`), and formalizes Layer 1 DB rollback vs Layer 2 post-batch checks (`§6`). |
| **4** | `PHASE_1F_B_EXHAUSTED_UNOWNED_DEPLOYMENT_CORRECTION_ADDENDUM.md` | `49,677 B` | **Highest precedence:** `§9` supersedes conflicting clauses in Docs 1–3 by adding `attempt_count < max_attempts` to unowned parking (`P0–P2`), defining atomic `T0–T3` terminal `deployment_dlq` batching, specifying the 11-branch state matrix (`§5`), and adding `EXH-01`..`EXH-10` (`§7`). |

### Supporting Baseline & Readiness Context Verified on Disk
- `PHASE_1F_B_PRE_T0_BASELINE_CERTIFICATION.md` (`24,144 B`) — historical `16:47:21Z` capture receipt (target `/tmp/clareos-baselines/` now wiped).
- `PHASE_1F_B_PRE_T0_RECOVERY_SAFEGUARD_AUDIT.md` (`23,986 B`) — warned explicitly (`§A.2`, lines `17–18, 48–61`) that `/tmp` resides on container-ephemeral `overlay` storage and cannot survive container rebuilds.
- `PHASE_1F_B_LOCKFILE_VERIFICATION_REPORT.md` (`14,364 B`) — documented `bun.lock` (`0011ce19...`) post-hydration birth vs host ZIP omission.
- `PHASE_1F_B_GATE_A_B1_FINAL_CORRECTION_AUDIT.md` (`67,279 B`) — documented consolidated `GA-01`..`GA-10` guardrails, 11-step Staging (`§5`) & Production (`§6`) sequences, and `T8` isolation (`sites-apps-service.ts:1684`).

---

## 3. Actual Workspace & Baseline Verification

### 3.1 File Counts, Migrations & Zero-Drift Verification

| Check Area | Expected Pre-`T0` Baseline | Actual Disk Observation | Match Status |
| :--- | :--- | :--- | :---: |
| **`migrations/*.sql` count** | `38` (`0001`–`0038`) | **`38`** (`0001_initial.sql` .. `0038_cloudflare_oauth_permissions.sql`) | **PASS** |
| **Migration `0039` presence** | Absent | **Absent (`HAS_0039: False`)** | **PASS** |
| **All `38` migration SHA-256 digests** | `PHASE_1F_B_PRE_T0_BASELINE_CERTIFICATION.md:125–162` | **38 / 38 byte-for-byte identical SHA-256** *(see byte-table note below)* | **PASS** |
| **`REQUIRED_MIGRATIONS` parity** | `38` entries (`src/worker/d1-bootstrap.ts:4–43`) | **38 entries**, exact `1:1` order with `migrations/` | **PASS** |
| **Source tree (`src/` + `server.ts`)** | `227` files | **`227` files** | **PASS** |
| **Scripts (`scripts/`)** | `21` files | **`21` files** | **PASS** |
| **Tests (`tests/` + Vitest specs)** | `68` files in `tests/` (`67` total Vitest files incl. `src/worker/security-autokey.test.ts`), `0` `phase1fb-*` files | **`68` files in `tests/`**, **`67` Vitest files**, **`0` `tests/phase1fb-*.test.ts`** | **PASS** |
| **Phase 1F-B code symbols in `src/`/`scripts/`/`tests/`** | `0` occurrences (`MAINTENANCE_MODE`, `reconcile-oauth-0039`, `buildDirectConfirmBatch`, `buildBrokerConfirmBatch`, `buildPendingQuarantineBatch`, `oauth_reconciliation_runs`, `oauth_confirm_commit_verifier`, `idx_deploy_outbox_pending_unique`, `RemoteD1HttpAdapter`) | **`0` matches** across all source, scripts, tests, and migrations | **PASS** |
| **Git repository (`.git`)** | Absent | **Absent (`GIT: False`)** | **INFO (Risk)** |
| **External Pre-`T0` baseline & export bundles (`/tmp/clareos-baselines/`, `/tmp/clareos-exports/`)** | Present per `PRE_T0_BASELINE_CERTIFICATION.md` | **ABSENT** (`No such file or directory`; wiped by `18:27–18:28Z` container reset) | **FAIL (Blocker)** |
| **`.data/` local SQLite & keys** | Pre-`T0` backups captured in `/tmp` | Freshly re-initialized (`mtime 2026-12-14T18:28:47Z`); prior SQLite backups wiped with `/tmp` | **FAIL (Blocker)** |

*Documentation Discrepancy Observed (Non-Blocking):* In `PHASE_1F_B_PRE_T0_BASELINE_CERTIFICATION.md:125–162`, the `Bytes` column in the markdown table lists stale byte numbers (e.g., `14,724` vs actual `14,272` on `0001_initial.sql`; `1,355` vs `4,265` on `0002_worker_proxy.sql`). Direct SHA-256 verification confirms **all 38 migration files on disk match all 38 SHA-256 digests in `:125–162` 100% identically** — the files themselves have not drifted.

### 3.2 Exact Bun Lockfile Issue (`bun.lock`)

Direct read-only inspection of `/app/applet/bun.lock`, `package.json`, `.gitignore`, `wrangler.toml`, `scripts/deploy.ts`, and `.github/workflows/*.yml` established the exact root cause and current mismatch:

1. **Container-Reboot SHA-256 Drift (`0011ce19...` → `bf8f31a1...`):**  
   - Current `/app/applet/bun.lock` (`109,452` bytes, `"lockfileVersion": 2`, `"configVersion": 1`, `mtime 2026-12-14T18:28:42Z`) has SHA-256 **`bf8f31a12960e348bbaab368ba20ab208952ee0dad962c078d9121e399bad47f`**.  
   - Earlier at `16:14:52Z`, `PHASE_1F_B_LOCKFILE_VERIFICATION_REPORT.md:13` recorded `bun.lock` (`109,452` bytes) with SHA-256 **`0011ce1978168b4cf00810f5bc806a8b7e8f2f61ff88cf5cc8325caa29b82d90`**.  
   - Because `package.json` hydrated at `18:27:37Z` and `bun.lock` appeared `65` seconds later (`18:28:42Z`), the platform container boot regenerated `bun.lock` locally rather than restoring a fixed snapshot lockfile.  
   - JSON comparison confirms **`0` mismatches** between current `package.json` and `bun.lock` across `dependencies`, `devDependencies`, and `overrides` (`ws: "^8.23.1"`), meaning the lockfile matches `package.json` ranges locally, **but transitive resolution checksums drifted from the earlier `0011ce19...` baseline**.
2. **No Fallback Lockfiles & Host ZIP Omission:**  
   - `bun.lockb`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, and `pnpm-lock.yaml` are **all absent**.  
   - `.gitignore` does **not** ignore `bun.lock`; rather, AI Studio's host-side snapshot / ZIP exporter excludes container-generated `bun.lock`.
3. **Strict CI Enforcement vs Mixed Local/Wrangler Commands:**  
   - `.github/workflows/ci.yml` (`:172` `test -f bun.lock`, `bun audit`), `deploy.yml` (`:48`), `ci-build.yml` (`:31`), and `tests-and-migrations.yml` (`:31`) all pin `bun-version: '1.4.4'` and hard-require `bun install --frozen-lockfile`.  
   - `package.json` declares neither `"packageManager"` nor `"engines"`, while `wrangler.toml:8` (`command = "npm run build:wrangler"`), `wrangler.toml:16`, and `scripts/deploy.ts` help text cite `npm` alongside Bun-preferring `scripts/deployment/validation.ts:107–138`.
4. **Action Constraint Applied:** `bun.lock` was **NOT** regenerated or modified in this verification pass.

---

## 4. Verification of Implementation-Critical Invariants (Specification vs Current Codebase)

### 4.1 Maintenance Mode
- **Specification Contract (`IMPLEMENTATION_SPEC §3.1`, `GA-09`, `FINAL_INTEGRITY §3–§4`, `EXHAUSTED_UNOWNED §4–§5`):**
  - `isMaintenanceModeEnabled(env)` evaluates `CLAREOS_MAINTENANCE_MODE === 'true'` across `src/worker/cloudflare-entry.ts` (`fetch`, `scheduled`, `queue`), `src/worker/index.ts` (defense-in-depth), and `server.ts`.
  - API requests (`/api/*`, `/_proxy-gateway/*`, `/.well-known/*`, excluding `/api/health`) fail closed with HTTP `503 MAINTENANCE_MODE_ACTIVE` (`Retry-After: 60`, `Cache-Control: no-store`).
  - `/api/health` remains HTTP `200` (`ok: true`, `status: 'healthy'`, `database: 'ready'`, additive `maintenance: boolean`) so `scripts/deployment/health-check.ts:50` (`validateLiveHealthPayload`) continues passing after Step 2 (`38/38`) and Step 9 (`39/39`), and static SPA assets remain served.
  - `scheduled` exits immediately without D1 writes; `queue` uses `LocalQueue.defer({ delaySeconds: 60 })` (no attempt burn) or atomic D1 outbox parking before `msg.ack()` (CF `msg.retry()` only on D1 lock/outage).
- **Current Disk Reality:** **Not yet implemented** (`0` matches for `MAINTENANCE_MODE`; `health-check.ts:50` checks `ok/status/database` cleanly against this contract).

### 4.2 Deployment Parking (`Attempt_Count < Max_Attempts`)
- **Specification Contract (`EXHAUSTED_UNOWNED ADDENDUM §2, §4.1, §9`):**
  - Supersedes earlier audits: `Statements P0–P2` inside a single `env.DB.batch()` restrict parking strictly to rows matching:
    - Unowned `Queued`/`Retrying`: `status IN ('Queued', 'Retrying') AND lease_owner IS NULL AND (lease_expires_at IS NULL OR lease_expires_at <= :nowIso) AND attempt_count < max_attempts`, OR
    - Expired retryable lease: `status IN ('Validating', 'Running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= :nowIso AND attempt_count < max_attempts`.
  - `Statements P1` and `P2` replicate the exact `d.attempt_count < d.max_attempts` and `lease_owner IS NULL` fences inside `EXISTS`/`FROM deployments d`.
  - Active unexpired leases (`status IN ('Validating', 'Running') AND lease_expires_at > :nowIso`) match `0` rows in `P0–P2` and are never cleared (`defer`/`retry`, no `ack()`).
  - Duplicate `'pending'` `deployment_outbox` rows are prevented by `P1` in-place refresh + `P2` `WHERE NOT EXISTS (...)` + proposed `0039` partial unique index `idx_deploy_outbox_pending_unique`.

### 4.3 Exhausted Deployment Handling (`Attempt_Count >= Max_Attempts`)
- **Specification Contract (`EXHAUSTED_UNOWNED ADDENDUM §3, §4.2–4.3, §5`):**
  - Exhausted unowned `Queued`/`Retrying` (`attempt_count >= max_attempts`) and exhausted expired `Validating`/`Running` rows match `0` rows in `P0–P2` and route exclusively to **atomic `Statements T0–T3`** inside one `env.DB.batch()`:
    - `Stmt T0`: Transitions `deployments` to `status = 'Failed'`, `queue_status = 'dead_lettered'`, clears `lease_owner`/`lease_expires_at`/`next_retry_at`, sets `error_code` (`MAX_ATTEMPTS_EXHAUSTED` or `LEASE_EXPIRED`) and `completed_at = :nowIso`.
    - `Stmt T1`: Upserts `1` durable `deployment_dlq` row (`UNIQUE(deployment_id)`), fenced on `d.completed_at = :nowIso` and `ON CONFLICT WHERE deployment_dlq.status = 'replayed' OR deployment_dlq.created_at != excluded.created_at` so duplicate or same-millisecond deliveries never overwrite existing dead-letter records or revive `'Failed'` rows.
    - `Stmt T2`: Closes any stale `'pending'` outbox row to `status = 'failed'`, releasing any partial unique index slot.
    - `Stmt T3`: Synchronizes `deployment_batches` counts/status atomically.
  - Live final attempts (`attempt_count === max_attempts` with active unexpired lease `lease_expires_at > :nowIso`) fail both `P0` and `T0` fences and stay untouched until completion or lease expiry.
- **Current Disk Gap (`src/worker/services/deployment-engine.ts:2088–2198`):** Directly verified that `recoverExpiredDeploymentLeases()` queries only `status IN ('Validating', 'Running')` and performs `UPDATE deployments`, `INSERT INTO deployment_dlq`, and `refreshBatchStatus()` as **three sequential `.run()` calls**, not an atomic `DB.batch()`. Must be refactored onto shared `T0–T3` during implementation.

### 4.4 Database Transaction Boundaries & OAuth Confirm Atomicity
- **Specification Contract (`CORRECTION_AUDIT §2, §8`, `FINAL_INTEGRITY §6`):**
  - Verified in `src/runtime/d1-sqlite.ts:192–215`: `LocalD1Database.batch()` rolls back (`ROLLBACK`) **only on thrown exceptions / `RAISE(ABORT)`**, never on `meta.changes === 0` or `RAISE(IGNORE)`.
  - Layer 1 DB atomicity enforces rollback via `SELECT RAISE(ABORT, ...)` on `ATOMIC_COMMIT_CLAIM_ID_REQUIRED` (`claim_id IS NULL` in `'consume'` mode), partial writes without consume, missing `audit_logs` binding (`B08-01`), or disjoint quarantine guard breaches (`B08-02`), with single immutable `:commitNowIso` + `<claimFence>` + `last_oauth_claim_id` across statements `0..k`.
  - Layer 2 TypeScript verification (`executeConfirmBatch`) runs post-commit solely to map `consumeChanges === 0 && totalPriorChanges === 0` -> `HTTP 409 OAUTH_CONFIRM_LEASE_LOST`, and fail closed (`500 ATOMIC_COMMIT_UNFENCED_PARTIAL_WRITE_DETECTED`) if `totalPriorChanges > 0`.
  - `RemoteReconciliationDatabase` (Step 10/11 CLI over D1 HTTP `/query`) is interface-separated from `TransactionalD1Database` with **no `.batch()` method** (`CORRECTION_AUDIT §3`).

### 4.5 Encryption Inventory & Step 10/11 Reconciliation
- **Specification Contract (`IMPLEMENTATION_SPEC §3.4`, `GATE_A_B1_FINAL §4, §8`):**
  - Canonical `ENCRYPTED_D1_INVENTORY` covers **`17` D1 tables / `28` ciphertext-IV pairs** + **`2` transient KV prefixes** (`mfa_pending:${userId}`, `oauth_exchange:${sha256Hex}`) requiring `>= 15m` `ENCRYPTION_KEY_PREVIOUS` overlap.
  - `retireLegacyD1AutoKey()` strictly requires `verifiedTables.length === 17 && verifiedPairs === 28 && deferredActiveClaims === 0 && failedRecords.length === 0 && tableErrors.length === 0 && ok === true`.
  - Step 10 reconciler (`cursor`-paginated `ORDER BY id ASC LIMIT 50`) isolates `connection_origin = 'broker'` and never modifies `authorized_account_ids_json`.
  - Step 11 asserts `0` anomalies across links, verifier table, temporary `_mig*`/`*_new` tables, and `GA-10` SQL FK orphan queries (`scripts/deployment/migrations.ts:426–431` currently skips `PRAGMA foreign_key_check` on `SQLITE_AUTH`).
- **Current Disk Gaps:** `src/worker/services/encryption-rotation.ts:118–128` still uses fail-open `listRowsSafe()` covering only a subset of tables; `scripts/reconcile-oauth-0039.ts` and `RemoteD1HttpAdapter` do not exist yet; `T8` (`src/worker/services/sites-apps-service.ts:1684`) remains isolated for a separate PR.

### 4.6 Queue Durability
- **Specification Contract (`FINAL_INTEGRITY §5`, `EXHAUSTED_UNOWNED §4.3, §5`):**
  - `LocalQueue` (`defer` preserves `attempt`) vs Cloudflare Queues (`max_retries = 3`, `wrangler.toml:41`, `~3–13m` window with no `defer` API).
  - Unbounded maintenance when D1 is available via atomic `P0–P2` outbox parking (or `T0–T3` DLQ for exhausted jobs) prior to `msg.ack()`.
  - Explicit prolonged-outage boundary (`D1 down > 3 retries`) explicitly documented and mitigated by post-maintenance `recoverPendingDeploymentOutbox()` + `recoverSelfHostedDeploymentState()` + `replayDeploymentDlqEntry()`.

---

## 5. 10-Point Gate A Readiness Checklist

| # | Checklist Item | Rating | Justification & Exact Verified Evidence |
| :-: | :--- | :---: | :--- |
| **1** | **Specification consistency** | **`PASS`** | All 4 specs exist on disk and align cleanly under `PHASE_1F_B_EXHAUSTED_UNOWNED_DEPLOYMENT_CORRECTION_ADDENDUM.md §9` supersession rules across maintenance, parking, exhausted handling, DB rollback, `17/28` encryption, and queue durability. |
| **2** | **Baseline integrity** | **`FAIL`** | `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/` and `/tmp/clareos-exports/` were **wiped** during container reboot (`18:27–18:28Z`), `.git` is absent, `.data/` reinitialized cleanly without prior backups on disk, and `bun.lock` SHA-256 drifted from `0011ce19...` to `bf8f31a1...`. *(All 38 migration SHA-256 hashes still match 100%, though baseline cert `Bytes` table `:125–162` has stale text numbers.)* |
| **3** | **Workspace integrity** | **`PASS`** | Exact baseline source/script/test counts (`227` source files, `21` scripts, `67` Vitest files / `68` in `tests/`), `0` `T0`–`T5` symbols in codebase, `bun.lock` matches `package.json` specifiers (`0` diffs). *(Resolve Item 2 lockfile SHA-256 reconciliation and `packageManager` before pushing.)* |
| **4** | **Migration readiness** | **`PASS`** | `38/38` `migrations/*.sql` byte-for-byte intact (`SHA-256` verified), `1:1` ordered parity with `REQUIRED_MIGRATIONS` (`d1-bootstrap.ts:4–43`), `0039` does not exist yet, and `GA-09` preserves `T0` on `38` migrations prior to `T1`. |
| **5** | **Transaction integrity** | **`NOT VERIFIED`** | Design and `LocalD1Database.batch()`/`RAISE(ABORT)` semantics verified (`d1-sqlite.ts:192–215`), **but** Migration `0039` triggers, `oauth-pending-claims.ts`, and `deployment-engine.ts:2149–2198` `T0–T3` `DB.batch()` consolidation are unimplemented and untested until `Gate B1`. |
| **6** | **Queue durability** | **`NOT VERIFIED`** | `P0–P2`/`T0–T3` SQL predicates, `LocalQueue.defer()`, and prolonged D1 outage boundaries are specified, **but** `handleQueueBatch()` maintenance parking, `recoverExpiredDeploymentLeases` unification, and Cloudflare Queues live retries remain unimplemented until `Gate B1` / `Gate B2`. |
| **7** | **Encryption inventory readiness** | **`NOT VERIFIED`** | Complete `17` tables / `28` pairs + `2` KV prefixes inventoried in spec, **but** `ENCRYPTED_D1_INVENTORY` (`encryption-inventory.ts`) and fail-closed `listRowsStrict()` (replacing `encryption-rotation.ts:118–128` `listRowsSafe()`) remain unimplemented until `T4` / `Gate B1`. |
| **8** | **Test coverage readiness** | **`NOT VERIFIED`** | All `67` existing Vitest files are intact on disk (unexecuted in this read-only pass), and **0** Phase 1F-B security/maintenance tests (`EXH-01..10`, `B.0.6/0.7` `34`, `B.0.8` `24`, `B.0.4/0.2`, `T0`, `RemoteD1HttpAdapter`) exist or have run yet (`T5` / `Gate B1`). |
| **9** | **Recovery and rollback readiness** | **`FAIL`** | Rollback procedures require a verified Pre-`T0` source tarball + `SHA256SUMS` + SQLite online backups before editing `T0` (`Sub-Approval A.1`). Because `/tmp/clareos-baselines/` is currently **missing** and `.git` is absent, there is **no recoverable Pre-`T0` archive on disk** today; also `reconcile-oauth-0039.ts` and `T0` maintenance mode do not yet exist. |
| **10** | **Deployment sequencing readiness** | **`NOT VERIFIED`** | Staging (`Gate B2`) & Production (`Gate C`) 11-step runbooks are fully defined, **but** `T0` (`CLAREOS_MAINTENANCE_MODE`, `/api/health` + `health-check.ts:50`), `scripts/deploy.ts` `--mode=reconcile`/pre-migrate gates, `GA-10` remote SQL FK checks (`migrations.ts:426–431`), and `bun.lock` CI alignment remain unimplemented/unreconciled. |

---

## 6. Blocking Findings & Required Pre-`T0` Remediation

Before editing any file for `T0`, the following concrete blockers must be resolved cleanly:

1. **Re-Capture & Persist Pre-`T0` Baseline Snapshot (`Sub-Approval A.1`) — Blocking:**
   - Re-run read-only Pre-`T0` baseline capture into a fresh `/tmp/clareos-baselines/phase1fb-pre-t0-<ts>/` directory (`tar.gz`, `SHA256SUMS`, `38` migration checksums, extracted restore verification, and `node:sqlite.backup()` of `.data/*.db` **strictly excluding** `.data/local-encryption.key` and `.data/local-session.secret`), **and export a copy off-container** because `/tmp` is ephemeral across container resets.
   - *(Optional housekeeping note: correct the stale `Bytes` column text in a future baseline receipt so sizes and SHA-256 match `migrations/*.sql` 1:1.)*
2. **Reconcile `bun.lock` Drift & Toolchain Consistency (`PHASE_1F_B_LOCKFILE_VERIFICATION_REPORT.md`) — Blocking for CI/Git Export:**
   - Diff current container `bun.lock` (`bf8f31a1...`) against `ClareOS/ClareOS` `main` (`0011ce19...` / upstream `HEAD`) **without** blindly regenerating `bun.lock`. Confirm one authoritative `bun.lock` is committed and preserved outside container-ephemeral exports (since UI ZIP downloads strip `bun.lock` and CI workflows `.github/workflows/{ci,deploy,ci-build,tests-and-migrations}.yml` enforce `bun install --frozen-lockfile` + `test -f bun.lock`).
   - Record follow-on housekeeping decision for declaring `"packageManager": "bun@1.4.4"` in `package.json` and aligning `npm` text references in `wrangler.toml:8` / `scripts/deploy.ts`.
3. **Formal Gate A Scope Confirmations:**
   - Confirm **`T8` (`src/worker/services/sites-apps-service.ts:1684`)** remains isolated to a separate post-`0039` PR (`GATE_A_B1_FINAL §8.5`).
   - Confirm whether **`T7` UI alignment** (`CloudflareOAuthPanel.tsx`, `AccountsView.tsx`) runs immediately after `T5` before UI rollout or in parallel before `Gate B2`.

---

## 7. Controlled Implementation Sequence Proposal

*Requires explicit user Gate A approval + Blockers §6 resolved before Step 0 begins:*

| Phase | Gate / Milestone | Authorized Work & Mandatory Sequencing Rule | Blocking Exit Condition |
| :---: | :--- | :--- | :--- |
| **0** | **Gate A Sign-Off + `Sub-Approval A.1` Pre-`T0` Snapshot** | Resolve §6 blockers: capture & externally archive fresh Pre-`T0` baseline (`38` migrations, `SHA256SUMS`, non-secret SQLite online backups), lock `bun.lock` reconciliation plan, record `T8`/`T7` scope choice. | Verified restore tarball + checksums + `SHA-256` match on disk & off-container backup. |
| **1** | **`T0` — Maintenance Mode + `38`-Migration Release Freeze (`GA-07`, `GA-09`)** | Implement `CLAREOS_MAINTENANCE_MODE` across `cloudflare-entry.ts`, `index.ts` (`/api/health` + `runScheduledSyncTasks` + `handleQueueBatch` `defer`/parking), `server.ts`, `wrangler.toml`, `health-check.ts`, `deploy.ts` (`--mode=migrate` maintenance gate, `--mode=reconcile`/Step 11 wiring), and `RemoteD1HttpAdapter`. Build & archive **`t0-pre0039-source.tar.gz` while `REQUIRED_MIGRATIONS.length === 38`** (`d1-bootstrap.ts:4–43`). | Pre-`0039` `T0` artifact archived (`38` migrations) + `T0` Vitest checks pass **before** creating `0039`. |
| **2** | **`T1` — Migration `0039` + Step 10/11 Core** | Create `migrations/0039_oauth_connection_lifecycle_hardening.sql` (incl. `idx_deploy_outbox_pending_unique` + 17 triggers), bump `REQUIRED_MIGRATIONS` to `39` + `performBootstrap()` parity (`d1-bootstrap.ts`), and implement `oauth-reconciliation.ts` + `reconcile-oauth-0039.ts` + `GA-10` remote SQL FK checks (`migrations.ts`). | `migrations:check`, `validate:wrangler`, `TC-MIG-01..03B` local pass. |
| **3** | **`T2` — Atomic Direct & Broker OAuth + Junction Lifecycle** | Implement `oauth-pending-claims.ts`, `scope-response.ts`, `security.ts`, `broker-installation.ts`, `accounts.ts`, `broker.ts`, `cloudflare-integrations.ts`, and `api.ts`. | `TC-A-01..10`, `TC-B-01..09`, `A01–A12`, `B01–B12`, `TC-PRV-01..02` pass. |
| **4** | **`T3` — D1 Distributed Refresh Leases & Timeouts** | Refactor `credentials.ts` 3-branch `refreshOAuthTokenWithLease()` (`45s`/`15s`/`10s`) and `cloudflare-api.ts` `AbortController` timeouts (`12s`/`5s`/`8s`/`6s`, `0` retries). | `TC-LCK-01..06` pass. |
| **5** | **`T4` — Unified Encryption (`17/28`) & Cleanup + Deployment Engine Refactor** | Create `encryption-inventory.ts`, harden `encryption-rotation.ts` (`listRowsStrict()`, `17/28` + `>= 15m` KV drain + `retireLegacyD1AutoKey()`), refactor `recoverExpiredDeploymentLeases()` onto shared atomic `T0–T3` `DB.batch()` (`deployment-engine.ts:2149–2198`), and update `auth-cleanup.ts`. | `TC-ENC-01..15`, `TC-CLN-01`, `EXH-01..10` pass. |
| **6** | **`T5` → `Gate B1` — Full Local Acceptance** | Author & run all new `tests/phase1fb-*.test.ts` suites + all `67` existing Vitest suites + `lint`, `migrations:check`, `validate:wrangler`, `validate:docs`, `build`. *(Optional `T7` UI alignment before `Gate B1`/`B2`; `T8` isolated to separate PR.)* | Explicit user **`Gate B1`** approval. |
| **7** | **`Gate B2` — 11-Step Staging Rollout** | Explicit user sign-off → deploy preserved `38`-mig `T0` artifact (Steps 2–3) → enable maintenance & verify `503` + cron/queue/lease drain (Step 4) → export & verify staging D1 backup (Step 5) → apply `0039` `--mode=migrate` (Step 6) → run `reconcile-oauth-0039.ts --env=staging` + Step 11 (Steps 7–8) → `--mode=upgrade --skip-migrate` (Step 9) → Stage 7 `17/28` rotation drill & remote checks (Step 10) → un-gate (Step 11). | All staging receipts (`28/28`, `0` Step 11 anomalies) + green CI Stage A. |
| **8** | **`Gate C` — 11-Step Production Rollout** | Explicit user sign-off + prod maintenance window → execute identical 11-step sequence (`clareos` / `clareos-db`), capturing D1 backup + Time Travel bookmark (Step 5) and retaining `ENCRYPTION_KEY_PREVIOUS` `>= 15m` until deferred `28/28 && deferredActiveClaims === 0` verification passes (Steps 10–11). | Live prod `/api/health` (`39/39`), `0` Step 11 / log anomalies, safe key retirement. |

---

## 8. Required Tests, Build Scripts & Acceptance Criteria

*(Identified read-only from `package.json` and the four authoritative specifications; **0 tests or scripts were executed in this pass**.)*

### 8.1 Existing Repository Verification Scripts (`package.json`)
- `bun run lint` (`tsc --noEmit`) — strict TypeScript check (no standalone ESLint config exists).
- `bun run migrations:check` — verifies `migrations/*.sql` parity with `REQUIRED_MIGRATIONS` and `inspectMigrationSqlSafety`.
- `bun run validate:wrangler` — validates `wrangler.toml` (`production`, `staging`, `preview`) and executes local in-memory D1 migrations.
- `bun run validate:docs` — validates Markdown anchors and links.
- `bun run test` / `bun run test:coverage` — runs Vitest across `67` existing test files (`490` passed + `1` live external skip historically) plus all new `T5` suites.
- `bun run build` / `bun run build:wrangler` — builds frontend (`dist/`) and Worker bundle (`build/worker/cloudflare-entry.js`).

### 8.2 Mandatory New Phase 1F-B Acceptance Suites (`T5` → `Gate B1`, `0` Exist Today)
- **`tests/phase1fb-maintenance-mode.test.ts` (`T0`, `EXH`):** `TC-MNT-01..04`, `TC-DPL-01..08`, `TC-QDUR-01..11`, and **`EXH-01`..`EXH-10`** (`EXHAUSTED_UNOWNED ADDENDUM §7` — unowned non-exhausted `P0–P2`, unowned exhausted `T0–T3`, expired exhausted `T0–T3`, live final-attempt `attempt_count === max_attempts` protection, 3x duplicate delivery idempotency, worker vs maintenance race, `Stmt T1` fault rollback, full drain + post-maintenance replay).
- **`tests/phase1fb-migration-0039.test.ts` (`T1`):** `TC-MIG-01..03B` (forward `0039` DDL, partial unique index `idx_deploy_outbox_pending_unique`, `17` triggers, Step 10 crash/resume/idempotency, `RemoteD1HttpAdapter` non-transactional parity, `GA-10` FK orphan checks).
- **`tests/phase1fb-pending-transactions.test.ts` & `phase1fb-quarantine-races.test.ts` (`T2`):** `TC-A-01..10`, `TC-B-01..09`.
- **`tests/phase1fb-audit-claim-binding.test.ts` & `phase1fb-quarantine-guards.test.ts` (`T2`):** `A01`–`A12` (`B08-01`) and `B01`–`B12` (`B08-02`).
- **`tests/phase1fb-refresh-leases.test.ts` (`T3`):** `TC-LCK-01..06`.
- **`tests/phase1fb-scope-provenance.test.ts` (`T2`):** `TC-PRV-01..02`.
- **`tests/phase1fb-encryption-inventory.test.ts` (`T4`):** `TC-ENC-01..15` (`17/28` parity, `listRowsStrict()`, `CLAIMED` deferral, `>= 15m` KV drain, `retireLegacyD1AutoKey()` gate).
- **`tests/phase1fb-junction-isolation-rbac.test.ts` (`T1`/`T2`/`T4`):** `TC-ISO-01..02`, `TC-PRI-01..04`, `TC-RBAC-01`, `TC-CLN-01`.

### 8.3 Acceptance Criteria for `Gate B1` → `Gate B2` → `Gate C`
- Zero tests left in `PROPOSED_NOT_IMPLEMENTED` or unexecuted status; zero `UNVERIFIED` security invariants in local tests.
- Staging (`Gate B2`) proves real D1 `json_each()` trigger performance, remote `/query` Step 10/11 convergence (`0` anomalies), `T0` pre-`0039` → `0039` → `T0`–`T5` upgrade path, and `17/28` key rotation + `>= 15m` drain before `Gate C`.

---

## 9. Rollback & Recovery Requirements

1. **Pre-`T0` Local Recovery (Mandatory Before Edits Begin):** Recreate and export `/tmp/clareos-baselines/phase1fb-pre-t0-<ts>/` off-container with `SHA256SUMS`, `restore-verify/`, and SQLite online backups excluding `.data/local-encryption.key` and `.data/local-session.secret`.
2. **Pre-`0039` `T0` Rollback Boundary (Steps 2–4 of `Gate B2`/`Gate C`):** Because `T0` is deployed first from its frozen `38`-migration release artifact while `0001`–`0038` D1 remains untouched, reverting a faulty `T0` rollout is an instant Cloudflare Worker version rollback (`wrangler` rollback) + `CLAREOS_MAINTENANCE_MODE = "false"`.
3. **Mandatory Step 5 Pre-DDL Backup & Time Travel:** Migration `0039` is a one-way schema/trigger forward transition; `Step 6` (`--mode=migrate`) is strictly blocked until Step 5 captures and checksum-verifies `wrangler d1 export ... --remote` and (in production) records a Cloudflare D1 Time Travel bookmark.
4. **Step 10 Reconciler Failure Recovery:** On remote D1 HTTP timeout/crash mid-Step 10, `CLAREOS_MAINTENANCE_MODE` stays `"true"`, operator inspects `/tmp/clareos-reconcile-<env>-*.json` and `oauth_reconciliation_runs`, and resumes forward via `npx tsx scripts/reconcile-oauth-0039.ts --env=<env> --resume` (or restores Step 5 D1 backup if fatal).
5. **Post-Maintenance Queue Recovery:** Immediately after lifting maintenance (`Step 11`), execute `recoverPendingDeploymentOutbox(env)` + `recoverSelfHostedDeploymentState(env)` until drained (`processed === 0`), and triage any `deployment_dlq` / `clareos-deploy-dlq` items explicitly via `POST /api/deployments/dlq/:id/replay` (`replayDeploymentDlqEntry`).
6. **Encryption Dual-Key Retention:** Keep `ENCRYPTION_KEY_PREVIOUS` active across `>= 15 minutes` after rotation (`mfa_pending`, `oauth_exchange` KV TTL drain) and never invoke `retireLegacyD1AutoKey()` until `verifiedTables === 17 && verifiedPairs === 28 && deferredActiveClaims === 0 && failedRecords.length === 0 && ok === true`.

---

## 10. Read-Only Safety Confirmation

| Strict Gate A Verification Guard | Verified Status |
| :--- | :---: |
| Modified any file in `src/`, `tests/`, `scripts/`, `migrations/0001`–`0038`, `wrangler.toml`, or `package.json`? | **No** |
| Regenerated, edited, or replaced `bun.lock`? | **No** |
| Created Migration `0039` or executed SQL, migrations, builds, Vitest suites, or deployments? | **No** |
| Modified secrets, environment variables, bindings, or existing Phase 1F-B spec/audit docs? | **No** |
| Accessed external `ClareOS/auth` or `ClareOS/api` repositories? | **No** |
| Created `/PHASE_1F_B_GATE_A_READINESS_REPORT.md` as the sole new file and halted before `T0`–`T5`? | **Yes** |
