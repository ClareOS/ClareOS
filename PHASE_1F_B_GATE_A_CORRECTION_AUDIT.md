# Phase 1F-B — Gate A Design Approval Correction Audit

**Document Status:** Strictly Read-Only Gate A Design Approval Correction Audit  
**Target Audited Document:** `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md`  
**Authoritative Design Chain:** `B.0.4` → `B.0.5` → `B.0.6` → `B.0.7` → `B.0.8` *(preserving `B.0.2` / `B.0.3` structural, index, trigger, and reconciliation baselines)*  
**Permitted Deliverable:** `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md` *(sole new file created)*  

---

## 1. Executive Summary

### Final Gate A Verdict: **`CONDITIONAL — CORRECTIONS STILL REQUIRED`**

The underlying Phase 1F-B database and security architecture across `B.0.4` → `B.0.5` → `B.0.6` → `B.0.7` → `B.0.8` (`PENDING -> CLAIMED -> CONSUMED | QUARANTINED | EXPIRED`, `oauth_confirm_commit_verifier`, exact audit-to-claim binding `B08-01`, unified quarantine guards `B08-02`, 3-branch `refreshOAuthTokenWithLease()`, 6-step primary junction lifecycle, and 17-table / 28-pair encryption rotation) is **architecturally sound and internally consistent**.

However, **`PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md` as written is NOT ready for unconditional Gate A sign-off** because this audit identified **three Gate A blockers** (across deployment ordering, gate circularity, and non-Git baseline recovery) plus **two supporting consistency/operational defects**:

| Finding ID | Severity | Location / Evidence | Operational or Security Impact | Required Correction | Blocks Gate A Approval? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`GA-01`** | **CRITICAL** | `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md:426-431`; `scripts/deploy.ts:155-197, 520-586`; `src/worker/d1-bootstrap.ts:3952`; `src/worker/cloudflare-entry.ts:32, 140, 147`; `src/worker/index.ts:377-418`; `wrangler.toml:45-50`; `accounts.ts:234-255, 1014, 2328-2339, 2423, 2625, 3611`; `broker.ts:307, 1775-1869`; `cloudflare-integrations.ts:1881, 1918, 2159, 2210` | **Old pre-0039 Workers fail violently against post-0039 D1 schema** (`CHECK` violations, Trigger `9.4` aborts, `trg_*_atomic_consume` aborts, `AUDIT_CONFIRM_INVALID_BINDING_CONTEXT`, and unlocked `*/15` cron sync/refresh races). Stage 5 applies `0039` on staging *before* Stage 6 deploys the Worker; Stage 9 runs `npm run deploy` (which applies `0039` before Worker deploy while old Workers still serve HTTP/cron) AND runs the new Worker *before* Step 10 reconciler / Step 11 finish. **No maintenance mode / read-only guard exists in current Worker code.** | Adopt **Strategy B (Controlled Maintenance Transition)** with new prerequisite task **`T0`** (fail-closed `CLAREOS_MAINTENANCE_MODE` HTTP/cron/queue guard + Step 10 CLI reconciler hook), pause/drain leases before DDL, deploy `0039` + Step 10 + Step 11 (`--mode=migrate`), deploy new Worker (`--mode=upgrade --skip-migrate`) while maintenance remains active via `keep_vars = true`, verify health, then un-gate traffic. | **YES** |
| **`GA-02`** | **HIGH** | `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md:330, 334, 344, 412, 414, 459-468` | **Circular Gate B / ambiguous local vs. remote test scope:** Current Gate B bundles local implementation certification (`T1`–`T7`, local tests, `tsc`, `build`) together with Exit Criterion #5 (*authorizing Stages 4–7 on `clareos-staging`*), while Section 6 mixes `"Application / Vitest + Remote D1 Staging"` in single rows (`TC-A-07`, `TC-B-01`, `TC-ENC-02`, `TC-LCK-01..06`, `TC-MIG-01..03B`). This obscures which checks prove local readiness vs. which require remote staging execution. | Split Gate B into **`Gate B1` (Local Implementation Acceptance)** and **`Gate B2` (Staging Execution Authorization)**; explicitly partition all tests into the 4 status classes (`Implemented and Executed Locally`, `Implemented but Not Executed`, `Proposed and Not Implemented`, `Staging-Only / Remote D1 Required`). | **YES** |
| **`GA-03`** | **HIGH** | `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md:6, 37, 461, 482`; host permissions verified (`..` `/app` is `root:root 755`, `.` is `appuser 755`, `/tmp` is `1777` with `189G` free) | **Unenforceable non-Git baseline & timing contradiction:** No `.git` exists in `/app/applet`. Line `:482` states `"Prior to starting T1 at Gate B"` and line `:461` puts baseline capture in Gate B Entry Criteria—**after** `T1`–`T7` would already be written! No writable snapshot path (`/tmp/...`, not `..`), no exclusion list (`node_modules/`, `dist/`, `.data/`), no SHA-256 manifest, no pre-`T0` baseline `test`/`lint`/`build` capture, and no deterministic restore + post-restore checksum check exist. | Mandate an **enforceable Pre-`T0` Baseline & Recovery Procedure** executed strictly **after Gate A sign-off and BEFORE any `T0`/`T1` file edit**: external archive + SHA-256 manifest in `/tmp/clareos-baselines/phase1fb-pre-t0-<ts>/`, verified baseline build/test capture, pre-edit integrity check, and verified restore + SHA-256 diff protocol. | **YES** |
| **`GA-04`** | **MEDIUM** | `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md:418, 426, 430` vs. `scripts/deploy.ts:135-197, 520-525` | **Script vs. Plan contradiction on `wrangler` vs. `npm run deploy`:** Line `:418` states `wrangler.toml` requires `npm run deploy` rather than bare `wrangler`, yet Stage 5 (`:426`) invokes bare `wrangler d1 migrations apply ...`, and Stage 9 (`:430`) runs `npm run deploy` *before* Step 10 reconciler (violating `deploy.ts:520` vs. Step 11 pre-traffic invariants). | Align Stages 5 & 9 with `scripts/deploy.ts` actual mechanics: run `npx tsx scripts/deploy.ts --env=<env> --mode=migrate` (which applies `0039` + schema check without Worker deploy) -> Step 10 TS reconciler -> Step 11 assertions -> `npx tsx scripts/deploy.ts --env=<env> --mode=upgrade --skip-migrate` (maintaining `stage5Proof` and `keep_vars = true` maintenance guard). | **NO** *(Operational fix covered by Track A & D)* |
| **`GA-05`** | **LOW** | `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md:482, 487` | **Gate reference typo & `T8` scoping:** Line `:482` cites `"Prior to starting T1 at Gate B"` (should be Gate A -> Pre-`T0`); line `:487` leaves `T8` (`sites-apps-service.ts:1684`) decision open for Gate A. | Correct `:482` timing reference to Gate A / Pre-`T0` and record explicit Gate A decision on `T8` scheduling (`bundled separately after T7` or `deferred PR`). | **NO** *(Editorial/Scoping cleanup)* |

---

## 2. Scope and Read-Only Confirmation

This audit was conducted strictly **read-only** against the current workspace (`/app/applet`):
- **Inspected without modifying:** `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md`, `PHASE_1F_B0_2_MIGRATION_0039_FINAL_DESIGN_AUDIT.md`, `PHASE_1F_B0_4_MIGRATION_0039_DESIGN_REMEDIATION_ADDENDUM.md`, `PHASE_1F_B0_5_MIGRATION_0039_FINAL_CORRECTION_AUDIT.md`, `PHASE_1F_B0_6_FINAL_TRANSACTION_INTEGRITY_AUDIT.md`, `PHASE_1F_B0_7_FINAL_CLARIFICATION_AUDIT.md`, `PHASE_1F_B0_8_FINAL_TARGETED_SECURITY_AUDIT.md`, `scripts/deploy.ts`, `wrangler.toml`, `.github/workflows/deploy.yml`, `src/worker/cloudflare-entry.ts`, `src/worker/index.ts`, `src/worker/d1-bootstrap.ts`, `src/worker/routes/accounts.ts`, `src/worker/routes/broker.ts`, `src/worker/routes/cloudflare-integrations.ts`, and `src/worker/services/inventory.ts`.
- **Verified read-only host environment facts:** `/app/applet` lacks `.git`; `/usr/bin/tar` and `/usr/bin/sha256sum` are present; `/app/applet` is owned by `appuser:appuser (755)`, parent `/app` is `root:root (755)` (not writable by `appuser`), and `/tmp` is `root:root (1777)` with `189G` free.
- **Confirmed non-mutation:** Zero edits to `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md`, `src/`, `tests/`, `migrations/0001`–`0038`, `scripts/`, `wrangler.toml`, or `.github/workflows/`. Zero migrations (`0039` does not exist), zero workspace snapshots, zero Vitest/build executions, and zero Cloudflare/D1/KV/R2 calls were made. Neither `ClareOS/auth` nor `ClareOS/api` was accessed.

---

## 3. Track A — Migration and Worker Deployment Compatibility

### 3.1 Verification of Current Codebase & Deploy Pipeline (`[EXISTING]`)

1. **No Maintenance or Read-Only Mode Exists Today:** Inspection of `src/worker/cloudflare-entry.ts:1-153`, `src/worker/index.ts:1-450`, and `wrangler.toml:48-112` confirms **zero** runtime maintenance-mode, OAuth/broker write-freeze, or cron-pause mechanism exists in the current Worker.
2. **Pre-0039 Worker Does NOT Detect or Reject Migration `0039`:** `getSchemaMigrationStatus()` (`src/worker/d1-bootstrap.ts:3952`) computes `missing = REQUIRED_MIGRATIONS.filter((m) => !appliedSet.has(m))`. When remote D1 has `39` applied migrations while the running old Worker expects `38`, `missing.length === 0`, so `ensureD1SchemaBootstrapped()` (`cloudflare-entry.ts:32, 140, 147`) reports the database as ready and **continues serving live HTTP traffic, queue batches, and `*/15` scheduled cron syncs against the incompatible post-0039 schema**.
3. **Current `scripts/deploy.ts` Behavior:** `buildDeployPlan()` (`scripts/deploy.ts:74-213`) runs `apply-d1-migrations` (`:155`), then `verify-d1-schema-post-migration` (`:163`, which sets `stage5Proof` required at `:520` to unlock deploy), and immediately runs `deploy-worker` (`:182`) with **no maintenance pre-gate, no cron pause, and no Step 10 reconciler hook**. Crucially, notice lines `:135-179`: `--skip-migrate` skips `check-pending-migrations` and `apply-d1-migrations`, while `verify-d1-schema-post-migration` **still executes** in `upgrade` mode, and `--mode=migrate` runs DDL + verification **without** deploying the Worker (`:196`). Also `wrangler.toml:5` sets `keep_vars = true`, preserving dashboard plaintext env vars across deploys.

### 3.2 Exact Failure Matrix: Old Pre-0039 Worker Against Post-0039 D1 Schema

Running the existing pre-0039 Worker against a D1 database where Migration `0039` (`Steps 1–9` + `B.0.6`–`B.0.8` triggers) has been applied causes immediate runtime aborts and data-integrity hazards across **every** core OAuth and account mutation path:

| Flow / Operation | Pre-0039 Worker Location (`[EXISTING]`) | Post-0039 Schema / Trigger Rule (`B.0.2`, `B.0.4`–`B.0.8`) | Concrete Outcome While Old Worker Runs Post-0039 |
| :--- | :--- | :--- | :--- |
| **Direct OAuth Start / Quick-Connect** | `accounts.ts:234-255` inserts `flow_source = 'accounts'` with `targetAccountId` written into `target_connection_id` (`:238, 251`). | `oauth_states_new` (`Step 3`, `B.0.2:220-260`) enforces `flow_source` target `CHECK` (`target_connection_id IS NULL` for `'accounts'`) + composite FK to `cloudflare_oauth_connections(organization_id, id)`. | **ABORT (`500`):** Re-auth targeting an account fails `CHECK` and/or composite `FOREIGN KEY constraint failed`. |
| **Direct OAuth Confirm (`POST /confirm`)** | `accounts.ts:2328-2339` sets `consumed_at` inside `DB.batch()` **without** `claim_id`, `access_token_iv = ''`, `commit_manifest_json`, or `oauth_confirm_commit_verifier`; `:1014, 1184` clear `oauth_connection_id = NULL` directly; `:2423` calls `recordAuditLog()` outside batch. | `trg_cf_oauth_pending_atomic_consume` (`B.0.6`), `trg_cf_accounts_oauth_ptr_update` (`B.0.2:1018-1023`), and `trg_audit_logs_oauth_confirm_requires_claim` (`B.0.8:149-211`). | **100% BROKEN (`500`):** `DB.batch()` aborts on `ATOMIC_COMMIT_NO_ACTIVE_CLAIM` / `SCRUB_INCOMPLETE` / `INVALID_MANIFEST` (or `Cannot clear oauth_connection_id while a primary junction link exists`); standalone audit insert aborts `AUDIT_CONFIRM_INVALID_BINDING_CONTEXT`. |
| **Direct OAuth Pending Inspection (`GET /pending`)** | `accounts.ts:2075-2142` ignores `quarantined_at` / `claim_id`, fails open on malformed JSON, defaults missing `scopeMetadata` -> `'provider_confirmed_full'`. | `cloudflare_oauth_pending` exposes `quarantined_at`, `claim_id`, strict provenance columns. | **SILENT CORRUPTION / MISREPORTING:** Returns stale `200` on quarantined/active-claimed rows (`CLAIMED` vs `QUARANTINED` illusion) and misleads user into confirming quarantined rows that will fail. |
| **Broker OAuth Confirm (`POST /broker/.../confirm`)** | `broker.ts:1775-1782` pre-burns `broker_oauth_pending` (`SET consumed_at = ?` without `claim_id`/`commit_manifest_json`); `:1831-1860` runs loop writes; `:307` writes `oauth_connection_id = NULL`; `:1862` writes post-batch audit. | `trg_broker_oauth_pending_atomic_consume`, `trg_cf_accounts_oauth_ptr_update`, `trg_audit_logs_oauth_confirm_requires_claim`. | **100% BROKEN (`500`):** Immediate abort at `:1775` (`ATOMIC_COMMIT_NO_ACTIVE_CLAIM`); direct->broker conversions also abort at `:307` due to `F5` active primary link. |
| **Integrations Callback / Reauth (`cloudflare-integrations.ts`)** | `cloudflare-integrations.ts:1881, 1918, 2159, 2210` sets `cloudflare_accounts.oauth_connection_id = connectionId` **directly** inside `INSERT`/`UPDATE` before any junction row exists. | Trigger `9.4` (`trg_cf_accounts_oauth_ptr_insert` / `update`, `B.0.2:977-985, 1008-1017`). | **100% BROKEN (`500`):** Every new or updated integration OAuth callback **aborts** (`oauth_connection_id requires an active primary junction link`). |
| **Account Quick-Connect (API Token) & Disconnect / Revoke** | `accounts.ts:2625` sets `oauth_connection_id = NULL`; `accounts.ts:3611` disconnects account leaving `oauth_connection_id` set without updating junction; `cloudflare-integrations.ts:2909-3127` leaves primary links stale. | Trigger `9.4` (`B.0.2:1018-1023`) + `CHECK (NOT (is_primary_for_account = 1 AND link_status IN ('disconnected','revoked','superseded')))`. | **BROKEN (`500`):** API-token replacement on an `F5`-linked account aborts (`Cannot clear oauth_connection_id while a primary junction link exists`); disconnect leaves inconsistent junction state. |
| **Token Refresh & `*/15` Scheduled Cron Sync** | `credentials.ts:70, 118-533`; `accounts.ts:2753`; `cloudflare-integrations.ts:2585-2885`; `src/worker/index.ts:406` -> `inventory.ts:43` (`resolveAccountToken`). | Step 6 `cloudflare_oauth_connections.refresh_lock_*`, normalized `'unknown_unconfirmed'` provenance, Step 10 secondary links & `granted_features_json`. | **RACE & PROVENANCE DRIFT:** Isolate-local Map allows concurrent refresh collisions on single-use CF refresh tokens during rollout; old `scope-response.ts` re-writes legacy `'provider_explicit'`/`'omitted_inferred'` statuses onto connections/accounts; cron mutates `cloudflare_accounts` mid-reconciliation (`Stage 9` runs `npm run deploy` before Step 10!). |
| **Scheduled Auth Cleanup** | `auth-cleanup.ts:64-253` | Pending tables with `quarantined_at`, active `claim_id`, `expires_at`. | Does not clean new states (benign short-term, misses retention until `T6` deploys). |
| **Non-OAuth / Read Paths** | Auth sessions, read-only listings (`GET /api/accounts`), Turnstile, worker builds. | Additive columns only (`last_oauth_claim_id`, provenance fields) + `oauth_states` / `cloudflare_oauth_pending` rebuilt in place. | Reads on `cloudflare_accounts` / `cloudflare_oauth_connections` remain schema-compatible (`SELECT *` tolerates additive columns), **except** pending/state UI DTOs omit provenance and `cron` sync triggers writes/refreshes. |

**Conclusion:** The existing pre-0039 Worker **cannot survive live traffic after Migration `0039` is applied**. Both **Stage 5 → Stage 6** (staging) and **Stage 9** (production) in `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md` leave an unguarded window where incompatible old Workers serve HTTP and `*/15` cron traffic against post-0039 D1, and Stage 9 deploys the live new Worker **before** Step 10 TS reconciliation and Step 11 cutover verification complete.

### 3.3 Strategy A (Expand/Contract) vs. Strategy B (Controlled Maintenance Transition)

| Comparison Dimension | Strategy A — Expand/Contract (Two-Phase Schema Split + Dual-Mode Worker) | Strategy B — Controlled Maintenance Transition (Fail-Closed Maintenance Gate + Single Atomic `0039`) |
| :--- | :--- | :--- |
| **1. Code & Schema Compatibility** | **Rejected / Incompatible with `B.0.4`–`B.0.8`:** Either requires deploying a dual-schema pre-0039 Worker that dynamically detects missing `0039` columns/tables (`claim_id`, `quarantined_at`, `cloudflare_oauth_connection_accounts`, `oauth_confirm_commit_verifier`) OR splitting `0039` into `0039_expand` (additive only, no triggers/`*_new` rebuilds) + `0040_contract` (rebuilds/triggers/CHECKs). Violates the audited single-`0039` (`REQUIRED_MIGRATIONS = 39`) contract and invalidates tested trigger boundaries. | **Preserves `B.0.4`–`B.0.8` 100% Intact:** Single authoritative `migrations/0039_*.sql` (`Steps 1–9`) and exact `T1`–`T7` implementation run against one schema contract. Zero dual-schema branch bloat. |
| **2. Request Handling** | Concurrent legacy OAuth/broker/refresh requests hit half-migrated schema (`F1`–`F5` vs. un-triggered writes) during the expand window, risking new orphan/unclaimed writes right before contract! | **Fail-Closed Deterministic Gating:** Pre-deployed maintenance guard (`CLAREOS_MAINTENANCE_MODE = "true"`) returns `503 MAINTENANCE_MODE_ACTIVE` (`Retry-After: 60`) for HTTP traffic (or OAuth/account/integration mutations) and cleanly no-ops `queue` and `scheduled` handlers while `/api/health` remains inspectable. |
| **3. Failure & Recovery** | Split-brain state if `0039_expand` succeeds, new Worker writes mixed rows, and `0040_contract` fails `Step 5` / `Step 8` on dirty live writes created during expand window. | **Clean Bounded Recovery:** Before DDL, wait `<= 45s` for in-flight leases (`refresh_lock_until` / `claim_expires_at` = 0) with zero new traffic entering. If `0039` fails, transaction rolls back or restores D1 backup untouched; if Step 10 pauses/crashes, resume via `cursor` in `oauth_reconciliation_runs` while traffic stays safely blocked. |
| **4. Rollback Limitations** | Worker rollback after `0040_contract` is **impossible** once triggers `9.4`, `atomic_consume`, and `audit_logs` trigger are installed; requires DB restore or dual-version maintenance anyway. | Explicitly acknowledges post-0039 **one-way DDL boundary**: once `0039` commits, rolling back to pre-0039 Worker code is invalid without restoring the pre-0039 D1 snapshot (`Stage 4`/`Stage 9` backup + D1 Time Travel). All post-0039 bugfixes in `T1`–`T7` stay in maintenance and roll forward—or full DB+Worker restore runs cleanly before reopening traffic. |
| **5. Security Risks** | High split-brain risk: requests landing between `0039_expand` and `0040_contract` bypass `trg_*_atomic_consume`, `trg_audit_logs_*`, and `trg_*_quarantine_guard`, violating `B08-01` & `B08-02` guarantees on live production tokens. | **Zero Trigger-Bypass Window:** Traffic is stopped before `0039` DDL and remains stopped until Step 10 + Step 11 (`0` verifier rows, `0` dangling pointers, `0` incomplete reconciliations, `28/28` encryption verified) pass on the deployed `T1`–`T7` Worker. |
| **6. Staging & Production Applicability** | Doubles deployment/migration choreography (`0039` + deploy 1 + backfill + `0040` + deploy 2) across both `staging` and `production`, while still needing a maintenance window for `*_new` table swaps (`READINESS_PLAN:473`). | **Directly Fits Both Environments:** Reuses `wrangler.toml` `keep_vars = true` + `scripts/deploy.ts --mode=migrate` and `--mode=upgrade --skip-migrate` cleanly; already aligns with Gate C's scheduled production maintenance window (`READINESS_PLAN:473`). |

### 3.4 Selected Strategy & Missing Prerequisites (`[REQUIRED FOR GATE A]`)

**Selected Strategy:** **Strategy B — Controlled Maintenance Transition.**  
However, Strategy B **cannot be executed safely today** without adding **Prerequisite Task `T0`** and correcting Stages 4–10 in `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md`:

1. **New Prerequisite Task `T0` — Fail-Closed Maintenance Mode & Step 10 Execution Hook (`[MISSING FROM CODE & CURRENT PLAN]`):**
   - **Runtime Guard (`src/worker/cloudflare-entry.ts` & `src/worker/index.ts`):** Add `CLAREOS_MAINTENANCE_MODE` (`'true' | 'false'`, default `'false'` in `wrangler.toml`, preserved across deploys via `keep_vars = true`). When `env.CLAREOS_MAINTENANCE_MODE === 'true'`:
     - `fetch`: Allow `GET /api/health` (returning `503` or `{ ok: true, maintenance: true, ... }` as appropriate so `verifyLiveHealthEndpoint` / operators can distinguish maintenance cleanly—note `scripts/deployment/health-check.ts` expects `200` on `/api/health` during `npm run deploy`, so either `health-check` passes maintenance-aware flag or `/api/health` returns `200` `{ status: 'maintenance', ok: true, ... }` while **all** other `/api/*`, `/_proxy-gateway/*`, and `/.well-known/*` routes immediately return `503 { error: 'Scheduled database maintenance in progress', code: 'MAINTENANCE_MODE_ACTIVE' }` with `Retry-After: 60` before touching D1 OAuth/account routes!).
     - `queue` & `scheduled`: Immediately log and return without executing `handleQueueBatch()` or `runScheduledSyncTasks()` (avoiding cron `syncAllConnectedAccounts` / `cleanupExpiredAuthRecords` / queue mutations during DDL & Step 10).
   - **Pre-0039 Rollout Requirement:** Because the *currently deployed* Worker lacks `CLAREOS_MAINTENANCE_MODE`, a small pre-migration release (deploying `T0` *before* `0039` exists, or deploying `T0` prior to enabling maintenance) **must** already be live on `staging` / `production` (or Cloudflare Worker traffic/cron disabled via maintenance route) **before** `CLAREOS_MAINTENANCE_MODE = 'true'` can take effect prior to `0039`!
   - **Step 10 CLI / Admin Execution Hook:** Provide an authenticated/local CLI or operator runner (`scripts/reconcile-oauth-0039.ts` or protected maintenance-bypass admin/CLI trigger using remote D1 / Worker binding) so Step 10 reconciler (`LIMIT 50`) and Step 11 assertions run **deterministically after `0039` DDL and BEFORE lifting `CLAREOS_MAINTENANCE_MODE`**.
2. **Corrected Staging & Production Transition Sequence (Fixing `deploy.ts` & Stage 5/6/9 Ordering):**
   - **Step A (Pre-Maintenance Readiness):** Confirm `T0`-capable Worker is live on target environment; verify `ENCRYPTION_KEY` & `ENCRYPTION_KEY_PREVIOUS`; wait/confirm `0` active `refresh_lock_until` leases (max `45s` drain).
   - **Step B (Enter Fail-Closed Maintenance + Backup):** Set `CLAREOS_MAINTENANCE_MODE = "true"` (stored in Cloudflare Worker vars, preserved by `keep_vars = true`). Confirm `/api/*` OAuth/account routes return `503` and cron/queue are idle. Export timestamped remote D1 backup (`wrangler d1 export <db> --remote`) and verify file integrity.
   - **Step C (Apply Migration `0039` Only — No Worker Deploy Yet):** Run `npx tsx scripts/deploy.ts --env=<env> --mode=migrate` (`scripts/deploy.ts:155-179`). This runs `apply-d1-migrations` (`0039`) and `verify-d1-schema-post-migration` without deploying the Worker (`:196`).
   - **Step D (Step 10 TS Reconciler + Step 11 Cutover Assertions):** Run Step 10 resumable reconciler (`ORDER BY id ASC LIMIT 50`) until `oauth_reconciliation_runs.status = 'completed'`; run Step 11 read-only assertions (`0` dangling pointers, `0` invalid primary links, `0` `'running'`/`'failed'` reconciliations, `0` rows in `oauth_confirm_commit_verifier`).
   - **Step E (Deploy Phase 1F-B Worker Under Maintenance):** Run `npx tsx scripts/deploy.ts --env=<env> --mode=upgrade --skip-migrate` (`scripts/deploy.ts:163-196` runs `verify-d1-schema-post-migration` to generate `stage5Proof`, deploys the new `T0`–`T7` Worker, and keeps `CLAREOS_MAINTENANCE_MODE = "true"` via `keep_vars = true`).
   - **Step F (Maintenance-Gated Smoke & Un-Gate):** Run maintenance-bypass / internal smoke validation (`staging`: `TC-A-07`, `TC-B-01`, `TC-LCK-*`, `TC-MIG-03B`, OAuth/broker/redirect smoke, Stage 7 encryption drill; `production`: health + Step 11 re-check). Then set `CLAREOS_MAINTENANCE_MODE = "false"` to resume live traffic and `*/15` cron syncs.

---

## 4. Track B — B1 / B2 / C Approval Gate Separation

### 4.1 Circular Dependency & Ambiguity in Current Plan (`[VERIFIED DEFECT]`)

`PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md` §9 (`:459-468`) defines a single **`Gate B — Implementation Approval`**:
- Its Purpose (`:460`) claims to verify everything *locally before touching staging Cloudflare D1/Workers*, yet Exit Criterion #5 (`:467`) embeds *"Explicit user authorization obtained to execute Stages 4–7 against `clareos-staging` / `clareos-db-staging`"* inside Gate B itself.
- Concurrently, Section 6 (`:330, 334, 344, 412, 414`) tags `TC-A-07`, `TC-B-01`, `TC-ENC-02`, `TC-LCK-01..06`, and `TC-MIG-01..03B` as `"Application / Vitest + Remote D1 Staging"` without separating what must pass locally on `LocalD1Database` / `node:sqlite` before staging from what can only pass on remote staging D1 (`clareos-db-staging`).
- **Resulting Circularity:** Gate B cannot be cleanly passed until staging authorization is granted, yet staging authorization depends on Gate B already passing; meanwhile, mixed local/remote test rows risk either blocking local sign-off or misrepresenting local mocks as remote staging proof.

### 4.2 Authoritative 4-Category Verification & Test Classification

Every test and verification claim in Phase 1F-B **must** be tracked strictly under one of these four disjoint classifications:

| Category | Exact Definition | Current Pre-`T0` Inventory (`[VERIFIED TODAY]`) | Required Before Gate |
| :--- | :--- | :--- | :--- |
| **1. Implemented and Executed Locally** | Existing test files in `tests/` + existing scripts (`lint`, `migrations:check`, `validate:wrangler`, `build`) actually executed locally via Vitest / `LocalD1Database`. *(Note: ephemeral `:memory:` `node:sqlite` prototypes from `B.0.6`–`B.0.8` do **NOT** belong here—they are design proofs only.)* | Pre-0039 existing regression baseline in `tests/` (`oauth-redirect.test.ts`, `oauth-redirect-ui.test.tsx`, `cloudflare-oauth-*.test.ts`, `broker-integration.test.ts`, `cbiv-broker-hardening.test.ts`, `f01-encryption.test.ts`, `p0-p1-remediation.test.ts`, `d1-migration-enforcement.test.ts`, `d1-schema-readiness-and-registration.test.ts`, `production-deploy-hardening.test.ts`, `auth-and-security.test.ts`, `accounts-and-projects.test.ts`, `security-hardening.test.ts`). | **Pre-`T0` Baseline** (before edits) & **Gate B1** (all regressions + all new Phase 1F-B Vitest tests implemented & executed locally) |
| **2. Implemented but Not Executed** | Test files or code modules written on disk during `T0`–`T8` that have not yet run against target harness (`vitest run`). **Always prohibited at Gate B1/B2/C sign-off** (`0` unexecuted tests allowed at sign-off). | **None currently** (`T0`–`T8` not started). | Must be **`0`** before **Gate B1** passes |
| **3. Proposed and Not Implemented** | Phase 1F-B acceptance specs currently documented only in `B.0.4`–`B.0.8` & Readiness Plan §6, with `0` files in `tests/`. | **`0/34`** `B.0.6`/`B.0.7` (`TC-A-01..10`, `TC-B-01..09`, `TC-ENC-01..15`), **`0/24`** `B.0.8` (`A01`–`A12`, `B01`–`B12`), **`0`** `B.0.4`/`B.0.2` (`TC-LCK-01..06`, `TC-PRV-01..02`, `TC-CLN-01`, `TC-MIG-01..03B`, `TC-ISO-01..02`, `TC-PRI-01..04`, `TC-RBAC-01`), plus proposed `T0` maintenance-mode tests. *(Ephemeral `:memory:` `node:sqlite` checks in `B.0.6`–`B.0.8` are NOT application Vitest suites.)* | Must transition 100% from Category 3 -> Category 1 before **Gate B1** |
| **4. Staging-Only / Remote D1 Required** | Tests/drills that **cannot** be proved solely in local SQLite (`LocalD1Database`) and require real Cloudflare staging infrastructure (`clareos-staging` / `clareos-db-staging`): remote D1 `json_each` trigger latency with 100+ accounts, real Worker `DB.batch()` & `12s` subrequest limits, multi-isolate remote D1 CAS contention (`TC-A-07` & `TC-B-01` & `TC-LCK-*` live smoke), real Step 10 remote reconciliation over staging data (`TC-MIG-03B` remote), live CF OAuth/broker/redirect flows, and Stage 7 `17/28` remote key rotation + `retireLegacyD1AutoKey()` + `>= 15m` KV drain (`TC-ENC-02` remote). | **`0` executed** (requires `Gate B2` approval). | Strictly gated behind **Gate B2**; 100% pass required before **Gate C** |

### 4.3 Separated Gate Architecture (`Gate B1` -> `Gate B2` -> `Gate C`)

- **`Gate B1 — Local Implementation Acceptance` (No Remote Cloudflare Access):**
  - Verifies `T0`–`T7` (`+ T8` if bundled at Gate A) are 100% implemented locally, `0` files remain in `Implemented but Not Executed` or `Proposed and Not Implemented` for local Vitest/SQLite suites, `verifyAllEncryptedSecrets()` (`17/28`) & `rotateAllEncryptedSecrets()` pass locally, `tsc --noEmit` / `validate:wrangler` / `migrations:check` / `npm run build` pass, and the SHA-256 diff against the Pre-`T0` Baseline Manifest accounts for every changed file.
  - **Passing `Gate B1` does NOT authorize touching `clareos-staging` or `clareos-db-staging`.**
- **`Gate B2 — Staging Execution Authorization` (Explicit User Sign-Off Required):**
  - Entry requires signed `Gate B1` + verified Stage 4 staging secret checklist (`ENCRYPTION_KEY`, `ENCRYPTION_KEY_PREVIOUS`) + `T0` maintenance-mode readiness on staging.
  - Authorizes executing Strategy B Staging Stages 4–7 (`CLAREOS_MAINTENANCE_MODE = "true"`, `clareos-db-staging` D1 backup, `--mode=migrate` `0039`, Step 10 reconciler, Step 11 assertions, `--mode=upgrade --skip-migrate` `clareos-staging` deploy, Stage 6 Staging-Only remote D1/OAuth/broker/redirect/concurrency verifications, and Stage 7 encryption rotation + retirement drill).
- **`Gate C — Production Authorization` (Explicit User Sign-Off Required):**
  - Entry requires signed `Gate B1` + complete Stage 4–7 evidence from `Gate B2` + CI Stage A pass + production maintenance window & backup readiness.

---

## 5. Track C — Pre-Implementation Workspace Baseline and Recovery

### 5.1 Defects in Current Baseline Note (`PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md:461, 482`)

1. **Timing Contradiction:** Gate B Entry Criteria (`:461`) places the snapshot *after* `T1`–`T7` implementation, and `§10.1 #1` (`:482`) writes *"Prior to starting T1 at Gate B"*—guaranteeing no clean pre-implementation baseline would exist before edits begin.
2. **Unwritable / Missing Storage Specification:** No concrete path is specified, and host inspection confirms `/app` (`..`) is owned by `root:root (755)` while the workspace runs as `appuser`—creating a backup in `..` would fail with `EACCES`. `/tmp` (`1777`, `189G` free) **is** writable external to `/app/applet`.
3. **No Manifest, Exclusions, Baseline Test Capture, or Verified Restore Protocol:** Simply saying *"snapshotted checksum-by-checksum"* fails to exclude transient/generated artifacts (`node_modules/`, `.data/`, `dist/`), fails to capture baseline `lint`/`test`/`build` pass/fail state, and lacks restore + post-restore checksum verification commands.

### 5.2 Enforceable Pre-`T0` Workspace Baseline & Recovery Procedure *(Design Only — Do NOT Run During This Audit)*

This procedure is a **mandatory prerequisite executed strictly AFTER Gate A Design Approval and BEFORE creating or modifying any file in `T0`–`T8`**:

1. **External Baseline Directory Layout (Outside `/app/applet`):**
   ```bash
   export BASELINE_TS="$(date -u +%Y%m%dT%H%M%SZ)"
   export BASELINE_DIR="/tmp/clareos-baselines/phase1fb-pre-t0-${BASELINE_TS}"
   mkdir -p "${BASELINE_DIR}"
   ```
   Stores:
   - `clareos-pre-t0-source.tar.gz` — complete source/config/migration/test archive
   - `baseline-files.sha256` — deterministic sorted SHA-256 manifest of every included file
   - `baseline-checks.log` — verbatim exit codes & outputs of pre-`T0` baseline checks
   - `task-diffs/` — per-task (`T0`..`T8`) SHA-256 delta logs created as each task completes

2. **Exact Inclusion & Exclusion Scope:**
   - **Included in Archive & `baseline-files.sha256`:** All repository source, configuration, scripts, tests, migrations, docs, and audit reports (`src/`, `tests/`, `migrations/`, `scripts/`, `public/`, `docs/`, `.github/`, `package.json`, `bun.lock`, `wrangler.toml`, `tsconfig*.json`, `vite.config.*`, `vitest.config.*`, `index.html`, `server.ts`, `metadata.json`, `.env.example`, `.dev.vars.example`, `.gitignore`, root `*.md`).
   - **Excluded (Regenerable / Runtime State):** `./node_modules`, `./dist`, `./.data`, `./.wrangler`, `./coverage`, `./tmp`.

3. **Baseline Snapshot, Manifest & Clean Verification Capture Commands:**
   ```bash
   # From /app/applet:
   find . -maxdepth 1 # sanity check
   find . \
     \( -path './node_modules' -o -path './dist' -o -path './.data' -o -path './.wrangler' -o -path './coverage' \) -prune \
     -o -type f -print | LC_ALL=C sort > "${BASELINE_DIR}/baseline-filelist.txt"

   # Generate SHA-256 manifest over every tracked baseline file:
   xargs -a "${BASELINE_DIR}/baseline-filelist.txt" -d '\n' sha256sum > "${BASELINE_DIR}/baseline-files.sha256"

   # Create compressed source archive outside workspace:
   tar -czf "${BASELINE_DIR}/clareos-pre-t0-source.tar.gz" --files-from="${BASELINE_DIR}/baseline-filelist.txt"

   # Capture pre-implementation verification baseline BEFORE touching any file:
   {
     npm run lint
     npm run migrations:check
     npm run validate:wrangler
     npm run test
     npm run build
   } > "${BASELINE_DIR}/baseline-checks.log" 2>&1
   ```
   *(Pre-`T0` Gate Check: verify archive extracts cleanly to a temp check dir `tar -tzf ... >/dev/null` and `(cd /app/applet && sha256sum -c "${BASELINE_DIR}/baseline-files.sha256" --quiet)` exits `0` **before** editing the first line of `T0`.)*

4. **Incremental Change Tracking (`T0`–`T8`) Without `.git`:**
   - After completing each task `Tk` (`T0`..`T8`), regenerate a current filelist + SHA-256 manifest and record added/modified/deleted files vs. `baseline-files.sha256` into `"${BASELINE_DIR}/task-diffs/${Tk}.diff"` so every change remains auditable even without `.git`.

5. **Deterministic Local Rollback / Restore & Verification Procedure:**
   If local implementation (`T0`–`T8`) must be aborted and rolled back to the exact Pre-`T0` state:
   ```bash
   # 1. Remove any newly created files (e.g., migrations/0039_*.sql, new services/tests) not in baseline-filelist.txt:
   find . \
     \( -path './node_modules' -o -path './dist' -o -path './.data' -o -path './.wrangler' -o -path './coverage' \) -prune \
     -o -type f -print | LC_ALL=C sort > /tmp/current-filelist.txt
   comm -23 /tmp/current-filelist.txt "${BASELINE_DIR}/baseline-filelist.txt" | xargs -r -d '\n' rm -f --

   # 2. Extract exact pre-T0 archive over /app/applet:
   tar -xzf "${BASELINE_DIR}/clareos-pre-t0-source.tar.gz" -C /app/applet

   # 3. Reset ephemeral local .data/ state if local SQLite tests ran 0039:
   rm -rf /app/applet/.data

   # 4. Mandatory post-restore integrity verification (MUST exit 0 with 0 extra files):
   sha256sum -c "${BASELINE_DIR}/baseline-files.sha256" --quiet
   find . \
     \( -path './node_modules' -o -path './dist' -o -path './.data' -o -path './.wrangler' -o -path './coverage' \) -prune \
     -o -type f -print | LC_ALL=C sort | diff -u "${BASELINE_DIR}/baseline-filelist.txt" -
   npm run migrations:check && npm run lint
   ```

---

## 6. Track D — Cross-Track Consistency Check (`B.0.4` → `B.0.8`)

| Cross-Track Dimension | Status | Verified Reconciliation Across `B.0.4`–`B.0.8` & Readiness Plan | Required Alignment Note |
| :--- | :--- | :--- | :--- |
| **`B.0.4`–`B.0.8` Supersession Chain** | **CONSISTENT** | All 12 supersession rules (`READINESS_PLAN` §2) accurately apply later audits over earlier ones: 3-branch refresh (`B.0.4`), strict direct vs. broker provenance (`B.0.4`), split `TC-MIG-03A`/`03B` (`B.0.4`), `stmt_k` terminal scrub last + `30s` claim leases (`B.0.5`), `broker_oauth_pending` `'unknown_omitted'` (`B.0.5`), `17/28` + `2` KV reconciliation (`B.0.5`), `commit_manifest_json` + `last_oauth_claim_id` + verifier (`B.0.6`), `7` encryption states (`B.0.6`+`B.0.7`), `audit_log_id`/`expected_mode`/`B6-a`/expired-row quarantine (`B.0.7`), exact audit-to-claim binding `B08-01` (`B.0.8`), disjoint pre-claim vs. post-claim quarantine triggers `B08-02` (`B.0.8`). | Preserve 100% unchanged. |
| **15-Component Migration `0039` Design** | **CONSISTENT** | Items 1–15 dependency order respects parent composite indexes (`Step 2`) before `*_new` table rebuilds (`Steps 3–4`), `_mig0039_*` parity assertions (`Step 5`), `broker_oauth_pending` sequential `ALTER TABLE` (`Step 6`), provenance normalization (`Step 7`), `F5` primary junction materialization (`Step 8`), and trigger installation **after** historical `INSERT`/`UPDATE` backfills (`Step 9` — including `trg_cf_accounts_oauth_ptr_*`, `trg_*_quarantine_guard`, `trg_audit_logs_oauth_confirm_requires_claim`, `trg_*_atomic_consume`, `trg_oauth_confirm_commit_verifier_insert`). | Ensure `Step 10` TS reconciler & `Step 11` invariant checks run *inside maintenance mode* before `0039` Worker traffic opens. |
| **Tasks `T0`–`T8`** | **CORRECTION REQUIRED** | `T1`–`T8` cover schema/bootstrap (`T1`), `17/28` encryption (`T2`), timeouts/provenance/allowlist (`T3`), 3-branch refresh (`T4`), pending claim & batch builders (`T5`), cleanup & Step 10/11 (`T6`), UI alignment (`T7`), and isolated `sites-apps-service.ts:1684` fix (`T8`). **Missing:** **`T0`** (Fail-Closed Maintenance Mode + Step 10 CLI execution hook). | Insert **`T0`** before `T1` (or execute `T0` pre-deployment before staging/prod `0039` cutover). |
| **34 + 24 + `B.0.4`/`B.0.2` Tests** | **CORRECTION REQUIRED** | `0/34` (`TC-A-01..10`, `TC-B-01..09`, `TC-ENC-01..15`) and `0/24` (`A01`–`A12`, `B01`–`B12`) plus `B.0.4`/`B.0.2` specs are cleanly listed, and `:memory:` SQLite proofs are properly distinguished from Vitest suites. **Gap:** Section 6 mixes `"Remote D1 Staging"` onto rows alongside local tests without Gate B1 vs. Gate B2 partitioning, and `T0` maintenance-mode tests are missing. | Partition local Vitest/SQLite test assertions (`Gate B1`) from Staging-Only remote D1 verifications (`Gate B2`), and add `T0` maintenance-mode tests. |
| **10-Stage Deployment Plan** | **CORRECTION REQUIRED** | Stages 5, 6, and 9 conflict with live compatibility (Track A), `scripts/deploy.ts` `--mode=migrate` / `--mode=upgrade --skip-migrate` flow (`GA-04`), and Step 10/Step 11 sequencing (`GA-01`). | Replace Stages 4–10 with Strategy B maintenance-gated flow documented in Section 9 below. |

---

## 7. Track E — Updated Approval Matrix

**Non-Inferred Approval Rule:** Satisfying or signing off on one gate **never** implies or auto-grants approval for any downstream gate. Every gate requires explicit, recorded sign-off.

| Gate | Mandatory Prerequisites | Required Evidence Artifacts | Blocking Conditions (Hard Stop) | Authorized Actions Upon Approval | Explicitly Prohibited Actions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`Gate A` — Design Approval** | • Track A (`Strategy B` + `T0` + corrected Stages 4–10) accepted<br>• Track B (`Gate B1` / `Gate B2` / `Gate C`) accepted<br>• Track C (Pre-`T0` `/tmp/...` baseline/SHA-256/restore) accepted<br>• Gate A decision recorded on `T8` (`sites-apps-service.ts:1684`) | • `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md`<br>• This `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md`<br>• User sign-off binding `GA-01`, `GA-02`, `GA-03` corrections + `T8` scope | • Proceeding to `T0`/`T1` without Track A–C binding<br>• Writing `0039` or editing code before Pre-`T0` baseline capture<br>• Assuming Git exists or using `..` for snapshots | • Execute **Pre-`T0` Workspace Baseline** (`/tmp/clareos-baselines/...`)<br>• Implement `T0`–`T7` (`+ T8` if approved) locally<br>• Author `migrations/0039_*.sql` & Vitest suites locally | • Running `0039` against staging or production D1<br>• Deploying any Worker to Cloudflare<br>• Touching remote D1/KV/R2 or `ClareOS/auth` / `ClareOS/api` |
| **`Gate B1` — Local Implementation Acceptance** | • Pre-`T0` baseline manifest verified<br>• `T0`–`T7` (`+ T8` if bundled) 100% implemented<br>• `0` tests left in `Implemented but Not Executed` or local `Proposed and Not Implemented` | • Clean `tsc --noEmit`, `validate:wrangler`, `migrations:check` (`39/39`, `[]` safety errors), `npm run build`<br>• Full Vitest pass (`34` + `24` + `B.0.4`/`B.0.2` + `T0` + all existing regressions incl. `oauth-redirect*`)<br>• Local `verifyAllEncryptedSecrets()` (`17/28`, `ok: true`)<br>• `task-diffs/` vs. `baseline-files.sha256` | • Any failed/skipped local test or unimplemented local test spec<br>• Any `inspectMigrationSqlSafety()` warning<br>• Missing Pre-`T0` baseline manifest<br>• Claiming `:memory:` SQLite or local Vitest proves remote D1 staging latency/behavior | • Certify local codebase & `0039` DDL ready for staging consideration<br>• Prepare Stage 4 staging checklist & request **Gate B2** | • **Touching `clareos-staging` or `clareos-db-staging`**<br>• Exporting/migrating remote D1 or deploying Workers<br>• Treating `Gate B1` as permission for staging |
| **`Gate B2` — Staging Execution Authorization** | • Signed **`Gate B1`**<br>• `T0` maintenance-mode deployable/live on staging<br>• Staging secrets verified (`ENCRYPTION_KEY`, `ENCRYPTION_KEY_PREVIOUS`)<br>• Explicit user sign-off for staging mutation | • `clareos-db-staging` exported SQL backup + integrity check<br>• `CLAREOS_MAINTENANCE_MODE = "true"` verified (`503` + cron pause)<br>• `--mode=migrate` `0039` applied + Step 10 `'completed'` + Step 11 `100%`<br>• `--mode=upgrade --skip-migrate` deploy + `Staging-Only` concurrency/latency/OAuth/broker/redirect logs<br>• Stage 7 `17/28` rotation + `retireLegacyD1AutoKey()` + `>= 15m` KV drain proof | • Missing verified `clareos-db-staging` backup<br>• Applying `0039` while staging Worker lacks maintenance gate<br>• Un-gating staging traffic before Step 10 + Step 11 pass<br>• Any `ATOMIC_COMMIT_*`, `AUDIT_CONFIRM_*`, or `< 28` `verifiedPairs` failure in Stage 6–7 | • Execute Strategy B Staging Stages 4–7 against `clareos-staging` & `clareos-db-staging`<br>• Resume Step 10 cursor forward on staging if interrupted<br>• Un-gate `CLAREOS_MAINTENANCE_MODE = "false"` on staging after smoke passes | • **Touching production `clareos` or `clareos-db`**<br>• Retiring `ENCRYPTION_KEY_PREVIOUS` before `28/28` & `>= 15m` drain<br>• Promoting staging failures to production |
| **`Gate C` — Production Authorization** | • Signed **`Gate B1` & `Gate B2`** with full Stage 4–7 evidence<br>• CI Stage A green (`validate:wrangler`, `migrations:check`, `test`, `build`)<br>• Production maintenance window approved<br>• `T0` maintenance-capable Worker live on `clareos` before cutover | • Timestamped `clareos-db` D1 export + D1 Time Travel checkpoint noted<br>• `ENCRYPTION_KEY` & `ENCRYPTION_KEY_PREVIOUS` checklist<br>• Production Step 10 `'completed'`, Step 11 `0` verifier rows / `0` dangling links, primary/dual `verifyAllEncryptedSecrets()` `28/28`, green `/api/health` | • Unverified staging Step 6/7 results<br>• Missing production D1 backup or active un-drained leases (`> 45s` check)<br>• Running `npm run deploy` without prior maintenance gate & separate `--mode=migrate` -> Step 10 -> `--mode=upgrade --skip-migrate` order<br>• Retiring legacy key while `ok === false` or `< 15m` post-rotation | • Execute Strategy B Production Stages 8–10 (`CLAREOS_MAINTENANCE_MODE = "true"`, backup, `--mode=migrate`, Step 10, Step 11, `--mode=upgrade --skip-migrate`, post-deploy checks, un-gate `CLAREOS_MAINTENANCE_MODE = "false"`) | • Running bare `wrangler deploy` without `stage5Proof`<br>• Lifting maintenance before Step 10 & Step 11 pass<br>• Deleting old `ENCRYPTION_KEY_PREVIOUS` prematurely |

---

## 8. Outstanding Risks and Blockers

1. **Gate A Blockers (`GA-01`, `GA-02`, `GA-03`):**
   - `T0` (Fail-Closed Maintenance Mode + Step 10 CLI hook) is not yet in `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md` or `src/worker/`.
   - Staging/Production deploy ordering must enforce Strategy B (`--mode=migrate` -> Step 10 -> Step 11 -> `--mode=upgrade --skip-migrate` -> un-gate) rather than un-gated `npm run deploy`.
   - Pre-`T0` external baseline (`/tmp/clareos-baselines/...`) must be captured *before* `T0`/`T1` edits start.
2. **Pre-Migration Production `T0` Deployment Requirement:** Because current `clareos` and `clareos-staging` production/staging Workers do not yet recognize `CLAREOS_MAINTENANCE_MODE`, `T0` (additive, schema-neutral against `0001`–`0038`) must be deployed—or traffic/crons paused at the Cloudflare routing/trigger layer—*prior* to turning maintenance mode on and applying `0039`.
3. **Inherited Operational Risks Requiring Stage 6–7 Remote Verification (`Gate B2`):**
   - Remote D1 CPU/latency for `trg_*_atomic_consume` `json_each()` on 100+ selected accounts.
   - Worker subrequest caps on probe fan-out inside `30s` claim / `45s` refresh TTLs (`12s`/`6s` HTTP timeouts).
   - Permanent No-2PC upstream boundary if Cloudflare rotates a single-use refresh token right before socket timeout (`B.0.4:116`).
   - One-way post-0039 D1 schema boundary (post-commit rollback requires D1 backup/Time Travel restore; no manual column drops).

---

## 9. Corrected Implementation and Deployment Sequence

```text
[Gate A Sign-Off (with GA-01, GA-02, GA-03 conditions + T8 decision)]
   │
   ▼
1. Pre-T0 Baseline Snapshot & Verify (/tmp/clareos-baselines/phase1fb-pre-t0-<ts>/)
   │  (tar + baseline-files.sha256 + baseline lint/test/build/migrations:check log)
   ▼
2. T0 — Fail-Closed Maintenance Mode (src/worker/cloudflare-entry.ts, index.ts, wrangler.toml)
   │      + Step 10 CLI / Maintenance Runner Hook (pre-0039 compatible!)
   │      [Optional safe pre-rollout: deploy T0-only build to staging/prod before 0039 exists]
   ▼
3. T1 (0039_*.sql + d1-bootstrap.ts) ──► T2 (17/28 Encryption Inventory & Rotation)
                                    └──► T3 (Timeouts, Strict Provenance, Allowlists)
   │
   ▼
4. T4 (3-Branch Refresh Leases) ──► T5 (Claims, Shared Batch Builders, Accounts/Broker/Integrations)
                                └──► T6 (Bounded Cleanup + Step 10 Reconciler + Step 11 Checks)
   │
   ▼
5. T7 (UI Provenance, Sibling Selector, Quarantine/Lease Errors)  [+ T8 Turnstile Fix if approved]
   │
   ▼
[Gate B1 — Local Implementation Acceptance]
   │  (All local Vitest/SQLite tests 100% implemented & passed, 0 unexecuted, tsc/build/17x28 local ok,
   │   SHA-256 diff vs. Pre-T0 baseline verified; ZERO remote D1/Worker changes authorized)
   ▼
[Gate B2 — Staging Execution Authorization]
   │
   ▼
6. Staging Strategy B Transition (Stages 4–7):
   4a. Verify T0 maintenance support live + secrets (ENCRYPTION_KEY, ENCRYPTION_KEY_PREVIOUS) + <=45s lease drain
   4b. Enable CLAREOS_MAINTENANCE_MODE="true" (503 API / paused cron & queue)
   4c. Export & verify clareos-db-staging SQL backup
   5a. Apply 0039 only: `npx tsx scripts/deploy.ts --env=staging --mode=migrate`
   5b. Run Step 10 TS reconciler (`LIMIT 50`) to `'completed'` + Step 11 assertions (`0` verifier/dangling)
   6a. Deploy Phase 1F-B Worker under maintenance: `npx tsx scripts/deploy.ts --env=staging --mode=upgrade --skip-migrate`
   6b. Run Staging-Only remote D1 latency/concurrency (`TC-A-07`, `TC-B-01`, `TC-LCK-*`, `TC-MIG-03B`) + OAuth/broker/redirect smoke
   7.  Run Stage 7 remote `17/28` encryption rotation + `>=15m` KV drain + `retireLegacyD1AutoKey()`, then set CLAREOS_MAINTENANCE_MODE="false"
   │
   ▼
[Gate C — Production Authorization]
   │
   ▼
7. Production Strategy B Transition (Stages 8–10):
   8.  Verify CI Stage A + Gate B1/B2 evidence + production maintenance window + T0 live on `clareos`
   9a. Enable CLAREOS_MAINTENANCE_MODE="true" + drain <=45s + export & verify `clareos-db` D1 backup
   9b. Apply 0039 only: `npx tsx scripts/deploy.ts --env=production --mode=migrate`
   9c. Run Step 10 TS reconciler (`LIMIT 50`) to `'completed'` + Step 11 assertions (`100%` pass)
   9d. Deploy Phase 1F-B Worker under maintenance: `npx tsx scripts/deploy.ts --env=production --mode=upgrade --skip-migrate`
   10. Verify `/api/health`, Step 11 = 0 anomalies, primary/dual `verifyAllEncryptedSecrets()` -> un-gate `CLAREOS_MAINTENANCE_MODE="false"` -> hold `ENCRYPTION_KEY_PREVIOUS >= 15m` until staging-parity retirement gate (`28/28`, `deferredActiveClaims === 0`) passes.
```

---

## 10. Final Gate A Verdict

**Verdict:** **`CONDITIONAL — CORRECTIONS STILL REQUIRED`**

**Binding Conditions Required to Grant Gate A Sign-Off and Begin Pre-`T0` / `T0` Work:**
1. **Bind Track A (`GA-01`, `GA-04`):** Adopt **Strategy B (Controlled Maintenance Transition)**, insert prerequisite task **`T0`** (fail-closed `CLAREOS_MAINTENANCE_MODE` HTTP/queue/cron guard + Step 10 CLI/runner hook), and mandate the `--mode=migrate` -> Step 10 -> Step 11 -> `--mode=upgrade --skip-migrate` -> un-gate sequence for both Staging and Production.
2. **Bind Track B (`GA-02`):** Replace single Gate B with **`Gate B1` (Local Implementation Acceptance)** and **`Gate B2` (Staging Execution Authorization)**, and enforce the 4-category test status taxonomy distinguishing local Vitest/SQLite proof from Staging-Only remote D1 verification.
3. **Bind Track C (`GA-03`, `GA-05`):** Enforce the **Pre-`T0` External Workspace Baseline & SHA-256 Recovery Procedure** in `/tmp/clareos-baselines/phase1fb-pre-t0-<ts>/` *before* `T0` or `T1` edits begin, and record the explicit Gate A decision on isolated side-finding `T8` (`sites-apps-service.ts:1684`).

Once the user ratifies these three binding conditions and `T8` placement at Gate A, **Gate A is satisfied to proceed immediately into Pre-`T0` Baseline Capture -> `T0` -> `T1`–`T7` local implementation (`Gate B1`)**.

---

## 11. Explicit Non-Implementation Declaration & Final Safety Confirmation

### Explicit Non-Implementation Declaration
This Gate A audit was executed **100% read-only** against the repository:
- `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md` was **NOT** modified.
- `migrations/0039_*.sql` was **NOT** created, edited, or executed.
- Zero existing application source files (`src/`), test files (`tests/`), migrations (`migrations/0001`–`0038`), deployment scripts (`scripts/`), configs (`wrangler.toml`, `.github/`), or historical audit reports (`PHASE_1F_B0*`) were modified.
- Zero workspace snapshots or SHA-256 baseline archives were created on disk during this audit.
- Zero database migrations, Vitest suites, builds, Cloudflare deploys, or D1/KV/R2 calls were executed.
- Neither `ClareOS/auth` nor `ClareOS/api` was accessed, and no `.git` history/commits were created or assumed.

### Final Safety Confirmation Checklist

| Safety Check | Verified Status |
| :--- | :--- |
| Was `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md` modified? | **No** |
| Were any source, test, migration, or configuration files modified? | **No** |
| Was Migration `0039` created or executed? | **No** |
| Were any database queries, migrations, or deployments executed? | **No** |
| Were any external repos (`ClareOS/auth`, `ClareOS/api`) accessed? | **No** |
| Was `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md` the only file created? | **Yes** |
