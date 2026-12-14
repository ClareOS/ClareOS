# ClareOS Phase 1F-B — Gate A Correction Audit B.1

**Document Status:** Strictly Read-Only Final Gate A Design Correction Audit  
**Target Audited Documents:**  
- `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md` *(Baseline Plan)*  
- `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md` *(Baseline Gate A Audit — `GA-01` through `GA-05`)*  
**Authoritative Design Chain Preserved:** `B.0.4` → `B.0.5` → `B.0.6` → `B.0.7` → `B.0.8` *(with `B.0.2`/`B.0.3` structural, index, trigger, and reconciliation baselines)*  
**Permitted Deliverable:** `PHASE_1F_B_GATE_A_B1_FINAL_CORRECTION_AUDIT.md` *(sole new file created)*  
**Non-Mutation Verification:** Zero existing files modified; Migration `0039` not created or run; zero SQL, migrations, tests, builds, baseline captures, restores, Cloudflare API calls, or Git commands executed; `ClareOS/auth` and `ClareOS/api` untouched.

---

## Epistemic Tag Legend

- **`[EXISTING]`** — Verified directly on disk in the current pre-`0039` repository (`migrations/0001`–`0038`, `src/`, `scripts/`, `wrangler.toml`, `.github/workflows/deploy.yml`).
- **`[AUDIT-SPECIFIED / REQUIRED BEFORE GATE B1]`** — Design specification established in this audit or `B.0.4`–`B.0.8` that **does not yet exist in repository code** and must be implemented and locally verified before `Gate B1` sign-off.
- **`[UNVERIFIED REMOTE RUNTIME]`** — Behavior dependent on live Cloudflare Workers / remote D1 / KV execution on `clareos-staging` or `clareos` (cannot be proved locally and requires `Gate B2` staging verification).

---

## 1. Executive Verdict

### Final Gate A Verdict: **`READY FOR GATE A APPROVAL`** *(Bound by Consolidated Corrections `GA-01` through `GA-10`)*

**What this verdict means:**  
All three remaining Gate A defects from `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md` — **`GA-06` (circular staging/production authorization)**, **`GA-07` (unproven remote D1 Step 10 reconciliation & `scripts/deploy.ts` compatibility)**, and **Track C baseline capture/restore safety defects** — plus two concrete deployment-tooling traps surfaced while auditing `scripts/deploy.ts`, `scripts/deployment/health-check.ts`, and `scripts/deployment/migrations.ts` (`GA-09` and `GA-10`), are now **resolved at the design level** with a technically valid, codebase-verified, internally consistent, and executable blueprint.

**Important Governance Boundary:**  
This audit report is a **design correction document only**. Even a **`READY FOR GATE A APPROVAL`** verdict **does NOT itself authorize** creating Migration `0039`, running baseline scripts, modifying application source files, or touching staging/production Cloudflare resources. Implementation begins **only after** the user explicitly grants **Gate A Design Approval** (binding all conditions below plus the `T8` sprint/PR decision), and remote operations remain strictly locked behind **Gate B1 → Gate B2 → Gate C**.

### Complete Gate A Finding Reconciliation Table

| Finding ID | Severity | Evidence / File / Section | Why It Matters | Required Correction & Resolution Status | Blocks Gate A Approval? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`GA-01`..`GA-05`** | Critical–Low | `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md` §1, §§3–6 | Pre-`0039` Worker incompatibility, single Gate B ambiguity, missing pre-`T0` baseline timing, `wrangler` vs `deploy.ts` discrepancy, `T8` scheduling. | **Preserved & Carried Forward:** Strategy B (`CLAREOS_MAINTENANCE_MODE`), `T0` prerequisite, `Gate B1`/`B2`/`C` split, 4-category test taxonomy, `--mode=migrate` / `--mode=upgrade --skip-migrate`, `T8` Gate A sign-off decision. | **Resolved (Carried & Bound)** |
| **`GA-06`** | **CRITICAL** | `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md` §7 (`:229-230`) & §9 (`:281, 295`) | Listed `"T0 live on staging"` as a *prerequisite* of `Gate B2` and `"T0 live on clareos"` as a *prerequisite* of `Gate C`, creating an impossible circular authorization loop (`Gate B1` forbids staging deploy; `Gate B2` forbids production deploy). | **Resolved in §2, §5, §6, §7 below:** `Gate B2` **starts WITH** deploying the pre-`0039` `T0` maintenance-mode Worker (`REQUIRED_MIGRATIONS = 38`) to `clareos-staging`; `Gate C` **starts WITH** deploying `T0` to `clareos`. Neither requires `T0` pre-deployed before gate sign-off. | **Resolved (Bound at Gate A)** |
| **`GA-07`** | **CRITICAL** | `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md` §3.4 (`:84`), §9 (`:285, 298`); `scripts/deploy.ts:5-213`; `scripts/deployment/validation.ts:5`; `src/runtime/d1-sqlite.ts:192`; `src/worker/cloudflare-api.ts:1165-1196` | Local TypeScript scripts bind `.data/worker-manager.db`, not remote Cloudflare D1. Also at Step 7 (between `0039` DDL and Step 9 upgraded Worker deploy), only `T0` is live—so Step 10 cannot sit on the upgraded Worker. `scripts/deploy.ts` has no Step 10 reconcile mode or Step 11 semantic gate today. | **Resolved in §3 below:** Specify dedicated remote CLI runner (`scripts/reconcile-oauth-0039.ts` / `--mode=reconcile` + Step 11 assertions in `scripts/deploy.ts`) using `RemoteD1HttpAdapter` (`D1DatabaseLike` over Cloudflare D1 `/query` REST API matching `cloudflare-api.ts:1165-1196`) + `scripts/deployment/configuration.ts` target DB resolution & `acquireDeployLock()`, gated into `T0`/`T6` before `Gate B1`. | **Resolved (Bound at Gate A)** |
| **`GA-08`** *(Track C)* | **HIGH** | `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md` §5.2 (`:171-177, 197`); host check (`id` = `root`, `.data` = `root:root 700` containing `local-encryption.key`, `worker-manager.db*`, `local-kv.db*`, `local-queue.db*`, `local-session.secret`, `r2/`) | Restore step `:197` ran `rm -rf /app/applet/.data`, destroying stateful local DB/keys/R2 files; capture `:171-177` grouped commands `{ ... } > log`, masking failures in `lint`/`migrations:check`/`validate:wrangler`/`test` behind the exit code of `build`. | **Resolved in §4 below:** Separate `.data/` into optional standalone `stateful-data/` backup (never wiped by source restore), run each baseline command individually saving per-command exit codes to `baseline-exitcodes.txt` / `.json`, verify `/tmp` writability & archive extract + `sha256sum -c`. | **Resolved (Bound at Gate A)** |
| **`GA-09`** *(Newly Surfaced)* | **HIGH** | `scripts/deploy.ts:589, 653-665`; `scripts/deployment/health-check.ts:36-70`; `src/worker/index.ts:167-250`; `src/worker/d1-bootstrap.ts:4-43` | Two hidden deployment failures discovered: (1) `executeDeployPlan` unconditionally runs `verifyLiveHealthEndpoint()` right after `deploy-worker` and fails unless `/api/health` returns HTTP `200` `{ ok: true, status: 'healthy', database: 'ready', migrations }` — blocking Step 9 `--mode=upgrade --skip-migrate` while `CLAREOS_MAINTENANCE_MODE = "true"` if `/api/health` returns `503` or `status: 'maintenance'` without updating `health-check.ts`; (2) `T1` bumps `REQUIRED_MIGRATIONS` to `39`, so a combined `T0`–`T7` build cannot deploy in Step 2 against a `38`-migration DB before `0039` is applied! | **Resolved in §2 & §3 below:** (1) `T0` preserves an independently buildable pre-`0039` release artifact (`REQUIRED_MIGRATIONS = 38`, before `T1` bumps `REQUIRED_MIGRATIONS` to `39`) for Step 2 deployment; (2) `T0` keeps `GET /api/health` schema-verifiable (`ok: true, status: 'healthy', database: 'ready', maintenance: true` — or updates `validateLiveHealthPayload()` to allow `status === 'maintenance'` cleanly) while failing closed (`503 MAINTENANCE_MODE_ACTIVE`) on all non-health routes. | **Resolved (Bound at Gate A)** |
| **`GA-10`** *(Newly Surfaced)* | **MEDIUM** | `scripts/deployment/migrations.ts:421-438`; `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md` §3 Item 1 (`:78`) | Remote Cloudflare D1 rejects `PRAGMA foreign_key_check;` with `SQLITE_AUTH` (`migrations.ts:426-431` silently skips it on remote deploys!). Relying solely on `PRAGMA foreign_key_check` for remote Step 11 would leave composite FKs unverified on `clareos-db-staging` and `clareos-db`. | **Resolved in §3 (#6) below:** Step 11 remote assertions must execute explicit SQL `LEFT JOIN` / `NOT EXISTS` foreign-key orphan checks across `oauth_states`, `cloudflare_oauth_pending`, `cloudflare_oauth_connection_accounts`, and `cloudflare_accounts` in addition to local `PRAGMA foreign_key_check`. | **Resolved (Bound at Gate A)** |

---

## 2. `GA-06` Resolution — Non-Circular Gate Separation (`Gate A` / `Gate B1` / `Gate B2` / `Gate C`)

### 2.1 Root Cause of the Prior Circularity (`[VERIFIED]`)
In `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md`:
- Section 7 (`:229`) required `"T0 maintenance-mode deployable/live on staging"` as a **prerequisite to obtain Gate B2**, and Section 7 (`:230`) required `"T0 maintenance-capable Worker live on clareos before cutover"` as a **prerequisite to obtain Gate C**.
- Section 9 (`:281, 295`) repeated the same prerequisite inside Steps 4a and 8.
- Because `Gate B1` strictly prohibits deploying to `clareos-staging` and `Gate B2` strictly prohibits deploying to production `clareos`, requiring `T0` to be *already live* on staging before `Gate B2` and *already live* on production before `Gate C` made both gates logically unsatisfiable without an unapproved out-of-band deployment.

### 2.2 Corrected Acyclic Gate Boundaries & `T0` Artifact Isolation

| Gate | What It Approves | Prerequisites Before Approval | Authorized Scope After Approval | Prohibited Actions |
| :--- | :--- | :--- | :--- | :--- |
| **`Gate A`** — Design Approval | Ratifies consolidated design (`B.0.4`–`B.0.8`, Readiness Plan, Gate A Audit `GA-01..05`, and this B.1 Audit `GA-06..10`) and sets the `T8` sprint decision. | All design contradictions reconciled; read-only audit chain signed off by user. | Pre-`T0` Baseline Capture (`/tmp/clareos-baselines/...`), followed by local implementation of `T0`, `T1`–`T7` (`+ T8` if approved), `scripts/reconcile-oauth-0039.ts`, and local tests targeting `Gate B1`. | Zero remote D1/KV/R2 reads or writes; zero `wrangler deploy` to `staging`, `preview`, or `production`. |
| **`Gate B1`** — Local Implementation Acceptance | Certifies that all Phase 1F-B code, Migration `0039`, `T0` maintenance guard, `health-check.ts` maintenance support, Step 10/11 CLI runner, and local Vitest suites are complete and pass locally. | Pre-`T0` baseline verified; `T0` pre-`0039` release artifact (`REQUIRED_MIGRATIONS = 38`) preserved before `T1` bumps `REQUIRED_MIGRATIONS` to `39`; `0` unexecuted/proposed local tests; `tsc`, `validate:wrangler`, `migrations:check`, `npm run build`, local `17/28` encryption & `oauth-redirect*` suites green; SHA-256 diff vs Pre-`T0` baseline verified. | Request **`Gate B2`** user sign-off; prepare staging secrets checklist (`ENCRYPTION_KEY`, `ENCRYPTION_KEY_PREVIOUS`, `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID`). | Still **zero** remote staging or production mutations (`clareos-staging` and `clareos` remain untouched). |
| **`Gate B2`** — Staging Execution Authorization | Authorizes the complete 11-step staging Strategy B transition against `clareos-staging` and `clareos-db-staging` — **starting WITH deploying `T0` (`38`-migration build) to staging**. | Signed `Gate B1`; verified staging D1/KV/R2 target IDs; confirmed staging operator credentials and `ENCRYPTION_KEY` / `ENCRYPTION_KEY_PREVIOUS`; explicit user sign-off for staging. | **Starts with Step 2:** Deploy `T0` (`REQUIRED_MIGRATIONS = 38`) to `clareos-staging` → verify `T0` maintenance control → enable `CLAREOS_MAINTENANCE_MODE="true"` & drain leases → backup `clareos-db-staging` → `--mode=migrate` (`0039`) → remote Step 10 & Step 11 → `--mode=upgrade --skip-migrate` (`T0`–`T7` `39`-migration build) → staging-only concurrency/latency/OAuth/`17x28` encryption drill → disable maintenance mode. | Zero mutations to production `clareos` or `clareos-db`; cannot promote failing or unverified staging runs to production. |
| **`Gate C`** — Production Authorization | Authorizes the complete 11-step production Strategy B transition against `clareos` and `clareos-db` — **starting WITH deploying `T0` (`38`-migration build) to production**. | Signed `Gate B1` & `Gate B2` with complete staging evidence (`Step 10 'completed'`, `Step 11 100%`, `TC-A-07`/`TC-B-01`/`TC-LCK-*` remote latency logs, Stage 7 `28/28` + retirement receipt); green CI Stage A (`deploy.yml`); approved maintenance window; explicit user sign-off. | **Starts with Step 2:** Deploy `T0` (`REQUIRED_MIGRATIONS = 38`) to `clareos` → verify `T0` maintenance control → enable `CLAREOS_MAINTENANCE_MODE="true"` & drain leases → export & verify `clareos-db` backup + Time Travel note → `--mode=migrate` (`0039`) → remote Step 10 & Step 11 → `--mode=upgrade --skip-migrate` (`T0`–`T7` `39`-migration build) → prod health/Step 11/encryption checks → disable maintenance mode (`keep ENCRYPTION_KEY_PREVIOUS >= 15m` until `28/28` retirement passes). | Never bypass Step 10/11 before lifting maintenance; never retire `ENCRYPTION_KEY_PREVIOUS` before `verifiedPairs === 28 && deferredActiveClaims === 0` + `>= 15m` drain. |

### 2.3 Resolving the Pre-`0039` `T0` vs. Post-`0039` `T1`–`T7` Build Artifact Split (`GA-09`)
Inspection of `src/worker/d1-bootstrap.ts:3952-3972` and `scripts/deploy.ts:520-525` (`[EXISTING]`) proves a subtle sequencing constraint:
- Once `T1` adds `0039` to `REQUIRED_MIGRATIONS`, any Worker bundle compiled from the `T1`–`T7` tree expects **`39` migrations** and throws `DATABASE_SCHEMA_NOT_READY` (`503`, `migrationBypassDetected: true`) against a **`38`-migration** database.
- Yet **Step 2** of both Staging and Production deploys `T0` *before* Step 6 applies Migration `0039` (`38` migrations applied on remote D1).
- **Mandatory Build Rule (`T0` Isolation):** `T0` (maintenance guard + `/api/health` maintenance flag + `CLAREOS_MAINTENANCE_MODE` var) **must be implemented cleanly on top of the `38`-migration tree (`REQUIRED_MIGRATIONS = 38`) FIRST**, compiled/verified, and preserved as an immutable build/source snapshot (`${BASELINE_DIR}/t0-pre0039-source.tar.gz` + SHA-256) **before `T1` edits `REQUIRED_MIGRATIONS` to `39`**. In Step 2 (`Gate B2` and `Gate C`), the operator deploys that exact verified `T0` (`38`-migration) artifact via `--mode=upgrade --skip-migrate` (which verifies `38/38` schema readiness cleanly!). Then in Steps 6–9, the operator executes from the full `Gate B1`-certified `T0`–`T7` (`39`-migration) workspace.

---

## 3. `GA-07` Resolution — Proven Remote D1 Step 10 & Step 11 Execution Mechanism

### 3.1 Why Local Node/TS Cannot Directly Access Worker `env.DB` (`[VERIFIED]`)
- `LocalD1Database` (`src/runtime/d1-sqlite.ts:192`) wraps `node:sqlite` against a local file (`.data/worker-manager.db`), **never** remote Cloudflare D1.
- Cloudflare `env.DB: D1Database` bindings exist **only** inside a deployed Cloudflare Worker isolate (`src/worker/cloudflare-entry.ts:32`).
- `scripts/migrate-d1.ts:122-125` explicitly refuses `--remote`. Therefore, any claim that a standalone `tsx` script can directly pass `env.DB` into `reconcileOAuthMigrations(env.DB)` without a concrete remote transport is **false and invalid**.

### 3.2 Evaluation of Candidate Remote Execution Mechanisms

| Candidate Mechanism | Works in Steps 6 → 7 → 8 → 9 Order? | Runs TypeScript `evaluateGrantedFeatureAccess()` & JSON Logic? | Parameterized SQL & Error Handling | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **A. Bare `wrangler d1 execute --remote --command/--file` SQL Only** | Yes (runs before Step 9). | **NO.** Step 10 (`B.0.2:1048`) requires cursor loop over `cloudflare_oauth_connections`, `JSON.parse()` on `authorized_account_ids_json` / `granted_scopes_json` / `permission_probe_json`, `evaluateGrantedFeatureAccess()`, union/dedup across arrays, and secret-free discrepancy projection. Pure SQL triggers huge fragile string logic, and CLI spawning per row lacks structured parameterized `{ sql, params }` binds. | No clean `--params` JSON binding in `wrangler d1 execute`. | **REJECTED** as primary runner *(wrangler CLI remains used for `--mode=migrate` DDL and `d1 export` backup only)*. |
| **B1. Authenticated Admin Endpoint on the *Upgraded* `T1`–`T7` Worker** | **NO.** Step 7 (Step 10) and Step 8 (Step 11) execute **before** Step 9 deploys the upgraded `T1`–`T7` Worker. If you deployed `T1`–`T7` before Step 10, maintenance/bypass bugs or half-reconciled connections would already sit on the live Worker runtime, and Workers face a `30s` CPU limit. | Yes (if deployed). | Native `D1Database` binding (`DB.batch()`). | **REJECTED** (violates Step 6 → 7 → 8 → 9 cutover invariant & introduces Worker HTTP admin attack surface). |
| **B2. Authenticated Admin Endpoint Bundled Inside Pre-`0039` `T0` Worker** | Technically runs in Step 7, **but undesirable:** couples `T0` (which must deploy onto `38`-migration DB in Step 2) to post-`0039` reconciliation code (`oauth_reconciliation_runs`, `cloudflare_oauth_connection_accounts`), requires provisioning a new internal admin secret across staging/prod, and remains bounded by Cloudflare Worker CPU/subrequest budgets on large D1 datasets. | Yes. | Native `D1Database` binding, but adds new remote HTTP attack surface. | **NOT SELECTED** (higher coupling & blast radius than CLI/REST runner). |
| **C. Controlled Local/CI TypeScript Runner via Cloudflare D1 HTTP `/query` API (`RemoteD1HttpAdapter`) `[SELECTED]`** | **YES — Exact Match for Steps 6 → 7 → 8 → 9.** Runs locally or from operator CI runner **after** `--mode=migrate` (`Step 6`) and **before** `--mode=upgrade --skip-migrate` (`Step 9`), while `T0` keeps all live Worker traffic & crons frozen (`503`). | **YES — 100% Code Parity.** Implements `D1DatabaseLike` (`src/worker/types.ts`) over Cloudflare's D1 REST API (`POST /accounts/{accountId}/d1/database/{databaseId}/query`, pattern `[EXISTING]` at `src/worker/cloudflare-api.ts:1165-1196`), invoking the **exact same** `src/worker/services/oauth-reconciliation.ts` TypeScript core tested locally against `LocalD1Database`. | **Native parameterized `{ sql, params }` JSON binding** — zero SQL string interpolation, zero Worker CPU limit, zero new Worker HTTP endpoints or admin secrets! | **SELECTED** *(Concrete, minimal blast radius, reuses existing repo APIs & target-isolation guards)*. |

### 3.3 Mandatory Architecture & Operational Guarantees (14 Required Dimensions)

All 14 operational and security requirements for the **Selected Mechanism (`scripts/reconcile-oauth-0039.ts` + `--mode=reconcile` / Step 11 gate)** are specified below (`[AUDIT-SPECIFIED / REQUIRED BEFORE GATE B1]`):

1. **Multi-Environment Target Isolation (`clareos-db-staging` & `clareos-db`) Without Mutating Worker Bindings:**
   - Reuses `inspectWranglerConfig()`, `validateDatabaseBindingTarget()`, `validateEnvironmentIsolation()`, and `resolveAndVerifyLiveEnvironmentAsync()` from `scripts/deployment/validation.ts` & `configuration.ts` (`[EXISTING]`).
   - Passing `--env=staging` resolves strictly to `clareos-db-staging` UUID; `--env=production` resolves strictly to `clareos-db` UUID; **zero** edits to `wrangler.toml` bindings or deployed Worker env vars.
2. **Cursor-Paginated `ORDER BY id ASC LIMIT 50` Execution:**
   - Calls the shared `oauth-reconciliation.ts` core (`runOAuthStep10Reconciliation(db, options)`), querying direct OAuth `cloudflare_oauth_connections` rows strictly in `WHERE id > :cursorId AND COALESCE(connection_origin, 'direct') != 'broker' ORDER BY id ASC LIMIT 50` batches, persisting `last_processed_connection_id` after every committed connection/batch inside `oauth_reconciliation_runs`.
   - **Important D1 HTTP API Transaction Note:** Unlike `LocalD1Database.batch()` (`BEGIN IMMEDIATE ... COMMIT` inside one SQLite connection), individual HTTP `/query` calls over REST do not hold an interactive JS transaction across separate HTTP round trips. Therefore, each 50-row batch's writes MUST either (a) bundle per-connection multi-statement writes cleanly or execute idempotently with deterministic upserts (`WHERE NOT EXISTS (...)` / keyed inserts) and advance `last_processed_connection_id` **only after** that batch's D1 HTTP writes succeed.
3. **Interruption & Deterministic Resume Forward (Zero Duplication):**
   - If the CLI process is killed or times out on batch `N`, re-running with `--resume` (default when a `'running'`/`'paused'`/`'failed'` row exists in `oauth_reconciliation_runs`, or creating a linked resume from `last_processed_connection_id`) picks up at `WHERE id > :lastProcessedConnectionId`.
   - Secondary links (`is_primary_for_account = 0`) guard against duplicates via the unique constraint on `cloudflare_oauth_connection_accounts(connection_id, cloudflare_account_id)` + `WHERE NOT EXISTS`.
   - Reconciliation issues use `INSERT INTO oauth_reconciliation_issues (...) ... ON CONFLICT DO NOTHING` backed by the partial unique index `idx_oauth_recon_issues_dedup(source_table, source_id, issue_code) WHERE resolution_status = 'open'` (`READINESS_PLAN` §3 Item 13).
4. **Strict Preservation of `authorized_account_ids_json`:**
   - The runner reads `authorized_account_ids_json` in read-only memory solely to restore missing `is_primary_for_account = 0` junction rows and record discrepancies; **zero `UPDATE` statements ever touch `authorized_account_ids_json`**.
5. **Broker OAuth Isolation (`connection_origin = 'broker'`):**
   - Step 10 queries explicitly exclude broker records (`AND COALESCE(connection_origin, 'direct') != 'broker'`). Broker `cloudflare_accounts` retain `'full' | 'partial' | 'unknown_omitted'`, `scope_response_provenance = 'unknown'`, `oauth_connection_id IS NULL`, and `0` rows in `cloudflare_oauth_connection_accounts` (`B.0.4` §4).
6. **Step 11 Assertions & Hard Block Before `--mode=upgrade --skip-migrate` (`GA-10` Fix Included):**
   - Before exiting `0`, the runner executes **Step 11 read-only invariant assertions** against remote D1:
     1. Dangling pointers: `SELECT COUNT(*) AS cnt FROM cloudflare_accounts a WHERE a.oauth_connection_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM cloudflare_oauth_connection_accounts j WHERE j.cloudflare_account_id = a.id AND j.connection_id = a.oauth_connection_id AND j.organization_id = a.organization_id AND j.is_primary_for_account = 1 AND j.link_status NOT IN ('disconnected','revoked','superseded'))` → **must be `0`**.
     2. Invalid primary links: `SELECT COUNT(*) AS cnt FROM cloudflare_oauth_connection_accounts WHERE is_primary_for_account = 1 AND link_status IN ('disconnected','revoked','superseded')` → **must be `0`**.
     3. Incomplete reconciliations: `SELECT COUNT(*) AS cnt FROM oauth_reconciliation_runs WHERE status IN ('running','failed')` → **must be `0`**, AND at least one `'completed'` run matches current schema/target.
     4. Verifier table & staging tables: `SELECT COUNT(*) AS cnt FROM oauth_confirm_commit_verifier` → **must be `0`**; `sqlite_master` tables matching `_mig%` or `%_new` → **must be `0`**.
     5. **`GA-10` Explicit SQL Foreign-Key Parity Queries (Compensating for Remote D1 `SQLITE_AUTH`):** Because `scripts/deployment/migrations.ts:426-431` confirms remote Cloudflare D1 returns `SQLITE_AUTH` on `PRAGMA foreign_key_check;`, Step 11 must **not** rely on `PRAGMA foreign_key_check` alone remotely. It MUST execute explicit SQL `LEFT JOIN` / `NOT EXISTS` orphan assertions verifying:
        - `0` `oauth_states` rows with non-null `target_connection_id` or `target_account_id` missing parent `(organization_id, id)`;
        - `0` `cloudflare_oauth_pending` rows with non-null `target_connection_id` or `target_account_id` missing parent `(organization_id, id)`;
        - `0` `cloudflare_oauth_connection_accounts` rows missing parent `(organization_id, connection_id)` or `(organization_id, cloudflare_account_id)`.
     6. Missing `0039` migration / `_wm_migrations` failed rows: `0` `'failed'` rows in `_wm_migrations`, `0039_*.sql` present in `d1_migrations`.
   - **Blocking Gate Before Step 9 Worker Deploy:** `scripts/deploy.ts` in `--mode=upgrade --skip-migrate` (when `REQUIRED_MIGRATIONS.length >= 39` and targeting remote D1) checks Step 11 readiness (`oauth_reconciliation_runs` completed + `0` Step 11 assertion failures) inside `verify-d1-schema-post-migration` — **hard-refusing to issue `stage5Proof` or deploy the upgraded Worker** if Step 10 has not completed or any Step 11 invariant fails!
7. **Authentication & Authorization Boundary:**
   - Remote HTTP `/query` execution requires authenticated `CLOUDFLARE_API_TOKEN` + verified `CLOUDFLARE_ACCOUNT_ID` via `resolveAndVerifyLiveEnvironmentAsync()` (`scripts/deployment/configuration.ts` + `auth.ts`). *(Note: unlike `wrangler` CLI OAuth session `wrangler login`, Cloudflare's `/client/v4/.../d1/database/.../query` REST endpoint requires a bearer API token; `--mode=reconcile` must fail closed immediately with an actionable message if `CLOUDFLARE_API_TOKEN` is absent or lacks `D1:Edit` permission.)*
   - Zero new Worker HTTP admin routes or bearer admin tokens are exposed on `clareos.workers.dev`.
8. **Least-Privilege & Secret Hygiene:**
   - All token error logs pass through `redactSecrets()` (`src/worker/crypto.ts`).
   - Step 10 never selects or logs raw OAuth `access_token_iv`/`encrypted_access_token`/`encrypted_refresh_token` columns during reconciliation (`metadata/scope/account-id projection only`); `oauth_reconciliation_issues` and `scope_discrepancy_summary_json` pass through `B.0.4` secret-free allowlists (`SENSITIVE_AUDIT_KEY_RE` safe).
9. **Concurrency Locking & Single-Execution Guarantee:**
   - **Three layers of concurrency protection:**
     1. Host file lock: `acquireDeployLock({ env, databaseKey })` (`scripts/deploy.ts:720-824`, `O_CREAT|O_EXCL` + stale PID/TTL recovery) blocks concurrent deploy/reconcile processes on the host.
     2. Remote D1 maintenance lock: `CLAREOS_MAINTENANCE_MODE = "true"` keeps `T0` Worker HTTP writes and `*/15` cron/queue syncs paused.
     3. Remote D1 run lease/CAS: Before starting a new run (unless `--resume` recovers an aborted `'running'` run cleanly), atomically guard against an actively advancing `'running'` row in `oauth_reconciliation_runs` (stale lease/heartbeat check).
10. **Retry & Timeout Semantics:**
    - `RemoteD1HttpAdapter` sets a `30_000ms` `AbortController` timeout per Cloudflare D1 `/query` call (matching `src/worker/cloudflare-api.ts:1189`).
    - Transient `HTTP 429 / 502 / 503 / 504` and network aborts retry up to `3` times with bounded jittered backoff (`500ms, 1500ms, 3500ms`) ONLY on read-only queries (`SELECT`) and explicitly idempotent writes; on permanent SQL error (`400`/`403`/`constraint`), fail immediately without blind loops, record redacted error on `oauth_reconciliation_runs`, and preserve cursor for `--resume`.
11. **Exact Failure Handling & Exit Codes:**
    - Exit `0`: Lock acquired cleanly → `oauth_reconciliation_runs.status = 'completed'` → all Step 11 assertions `= 0` failures (and `verifyAllEncryptedSecrets` read-only inventory check passes `17/17` tables).
    - Exit `1` (non-zero): Auth/account mismatch, missing maintenance confirmation (when required unless `--dry-run`), D1 SQL/timeout error, `'failed'` run status, or any non-zero Step 11 assertion — prints redacted summary and holds Step 9 deployment blocked.
12. **Logging & Operator Observability:**
    - Emits structured progress per 50-connection batch (`runId`, `env`, `databaseName`, `cursorConnectionId`, `batchCount`, `totalProcessed`, `secondaryLinksInserted`, `issuesRecorded`, `elapsedMs`) plus a final tabular Step 11 assertion report (`PASS`/`FAIL` count per invariant) and writes a non-secret JSON audit receipt to `/tmp/clareos-reconcile-<env>-<ts>.json`.
13. **Audit of `scripts/deploy.ts` Current Support vs. Missing Gaps (`[VERIFIED IN CODE]`):**

| Capability Required by Strategy B | Current State in `scripts/deploy.ts` & `scripts/deployment/*` (`[EXISTING]`) | Gap / Exact Code Requirement Needed Before `Gate B1` (`[AUDIT-SPECIFIED]`) |
| :--- | :--- | :--- |
| **`--mode=migrate` (Apply `0039` without Worker deploy)** | **`[PARTIALLY SUPPORTED]`** (`scripts/deploy.ts:155-179, 196`): Runs `verify-migrations` → `wrangler-whoami` → `inspect-secrets` → `check-pending-migrations` → `apply-d1-migrations` → `verify-d1-schema-post-migration`; skips `deploy-worker`. | Add mandatory pre-migrate check confirming `CLAREOS_MAINTENANCE_MODE === "true"` on the live Worker (or explicit `--allow-unmaintained-fresh-install` only for brand-new empty DBs in `install` mode) before applying `0039` to an existing DB. Note `apply-d1-migrations` populates `d1_migrations` (verified compatible with `d1-bootstrap.ts:3939-3946`). |
| **Step 10 Reconciler Execution (`reconcile`)** | **`[NOT SUPPORTED]`**: `DeployMode` (`validation.ts:5`) supports only `'install' | 'upgrade' | 'repair' | 'migrate' | 'prepare' | 'reset'`. No `reconcile` script or `RemoteD1HttpAdapter` exists in `scripts/`. | Implement `scripts/reconcile-oauth-0039.ts` (and/or `--mode=reconcile` in `scripts/deploy.ts`) driving `oauth-reconciliation.ts` over Cloudflare D1 HTTP `/query` API. |
| **Step 11 Integrity Assertions & Pre-Upgrade Gate** | **`[PARTIALLY SUPPORTED]`**: `runD1SchemaIntegrityAudit` (`migrations.ts:388-452`) checks tables, indexes, and critical columns, **but** skips `PRAGMA foreign_key_check` on remote D1 (`SQLITE_AUTH` `:426-431`) and performs zero Phase 1F-B semantic queries. | Add Step 11 assertions (including `GA-10` SQL FK orphan checks, `oauth_reconciliation_runs.status = 'completed'`, `0` dangling pointers, `0` invalid primary links, `0` `oauth_confirm_commit_verifier` rows) and **fail `verify-d1-schema-post-migration`** in `--mode=upgrade --skip-migrate` when `REQUIRED_MIGRATIONS.length >= 39` if Step 10/11 has not passed! |
| **`--mode=upgrade --skip-migrate` (Deploy Worker Under Maintenance)** | **`[PARTIALLY SUPPORTED]`**: `scripts/deploy.ts:135-196` skips `check-pending-migrations` / `apply-d1-migrations`, runs `verify-d1-schema-post-migration` for `stage5Proof`, and runs `deploy-worker`. **HOWEVER**, `:589, 653-665` ALWAYS runs `verifyLiveHealthEndpoint()`, and `health-check.ts:50` rejects any `/api/health` payload unless `ok === true && status === 'healthy' && database === 'ready'`! | **`GA-09` Fix Mandatory in `T0`:** Ensure `T0` keeps `GET /api/health` exempt from `503 MAINTENANCE_MODE_ACTIVE` and returning HTTP `200` with `{ ok: true, status: 'healthy', database: 'ready', maintenance: true, migrations: { required, applied, missingCount } }` (or update `validateLiveHealthPayload()` in `health-check.ts:50` to accept `status === 'maintenance' && ok === true && database === 'ready'`), so `--mode=upgrade --skip-migrate` verifies `39/39` migrations cleanly without lifting maintenance mode! *(Never disable `verifyLiveHealthEndpoint()`.)* |

14. **Dry-Run & Staging-First Testing Strategy:**
    - `scripts/reconcile-oauth-0039.ts --dry-run`: Executes read-only cursor scans, `evaluateGrantedFeatureAccess()`, discrepancy calculations, and all Step 11 assertions in read-only mode against `LocalD1Database` or remote staging D1, printing planned mutations with `0` SQL writes.
    - **Local Unit + Adapter Parity (`Gate B1`):** Unit-test `RemoteD1HttpAdapter` request serialization (`{ sql, params }`), retry/backoff on `429/503`, `redactSecrets`, and identical state parity vs `LocalD1Database` on `TC-MIG-03B` crash/resume fixtures.
    - **Staging Proof Before Production (`Gate B2`):** Run live against real dirty/seeded `clareos-db-staging` first; verify `Run 2 === Run 3` idempotency, inspect `/tmp/clareos-reconcile-staging-*.json`, and pass `Step 11` before `Gate C` is requested.

---

## 4. Track C — Baseline Capture and Restore Corrections (`GA-08`)

### 4.1 Verified Host State & Prior Audit Defects (`[VERIFIED]`)
1. **Verified Read-Only Host Environment Facts (`/app/applet`):**
   - Current process shell runs as `uid=0(root)`; `/app/applet` lacks `.git` and is owned by `appuser:appuser (755)`; `/tmp` is `root:root (1777)` and verified writable (`test -w /tmp` passed).
   - **`/app/applet/.data/` exists on disk (`root:root 700`)** and currently holds **live local runtime state**: `local-encryption.key`, `local-kv.db*`, `local-queue.db*`, `local-session.secret`, `r2/`, and `worker-manager.db*` (`~3 MB` WAL). *(Note: if executed later as non-root `appuser`, `.data` mode `700` owned by `root` would block read access unless permissions are checked first.)*
2. **Two Concrete Defects Found in `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md` §5.2 (`:171-177, 197`):**
   - **Defect C-1 (Destructive `rm -rf .data`):** Section 5.2 line `:197` executed `rm -rf /app/applet/.data` unconditionally during source restore — destroying `local-encryption.key`, `local-session.secret`, `worker-manager.db`, `local-kv.db`, `local-queue.db`, and `r2/` even when only rolling back TypeScript/migration files or non-DB tests!
   - **Defect C-2 (Shell Exit-Code Masking):** Section 5.2 lines `:171-177` ran `{ npm run lint; npm run migrations:check; npm run validate:wrangler; npm run test; npm run build; } > log 2>&1`. In POSIX shell, a `{ ... }` group returns **only the exit code of the final command** (`npm run build`), silently masking failures in `lint`, `migrations:check`, `validate:wrangler`, or `test`!

### 4.2 Corrected Pre-`T0` Baseline & Non-Destructive Restore Protocol *(Design Only — Do NOT Run During This Audit)*

Executed strictly **after Gate A Design Approval and BEFORE editing or creating any file in `T0`–`T8`**:

1. **Pre-Flight Writability, Disk Space & Permission Check:**
   ```bash
   set -euo pipefail
   test -w /tmp || { echo "FATAL: /tmp is not writable" >&2; exit 1; }
   df -Pm /tmp | awk 'NR==2 { if ($4 < 1024) { print "FATAL: <1GB free on /tmp"; exit 1 } }'
   export BASELINE_TS="$(date -u +%Y%m%dT%H%M%SZ)"
   export BASELINE_DIR="/tmp/clareos-baselines/phase1fb-pre-t0-${BASELINE_TS}"
   mkdir -p "${BASELINE_DIR}/logs" "${BASELINE_DIR}/task-diffs" "${BASELINE_DIR}/verify-extract"
   ```

2. **Explicit Workspace Directory Classification:**

   | Category | Exact Paths | Treatment in Baseline Snapshot | Treatment During Source Restore |
   | :--- | :--- | :--- | :--- |
   | **Tracked Archive Source, Migrations, Configs, Tests & Docs** | `src/`, `tests/`, `migrations/`, `scripts/`, `public/`, `docs/`, `.github/`, `package.json`, `bun.lock`, `wrangler.toml`, `tsconfig*.json`, `vite.config.*`, `vitest.config.*`, `index.html`, `server.ts`, `metadata.json`, `.env.example`, `.dev.vars.example`, `.gitignore`, root `*.md` | **Included 100%** in `clareos-pre-t0-source.tar.gz`, `baseline-filelist.txt`, and `baseline-files.sha256`. | Restored deterministically via `tar -xzf` after removing post-baseline files not in `baseline-filelist.txt`. |
   | **Preserved Local Stateful Runtime Data** | `./.data` (`worker-manager.db*`, `local-kv.db*`, `local-queue.db*`, `local-encryption.key`, `local-session.secret`, `r2/`) | **Excluded** from `clareos-pre-t0-source.tar.gz` & `baseline-files.sha256`; backed up **separately** to `${BASELINE_DIR}/stateful-data/` (iff `.data` exists & is readable; log `ls -ld .data` status explicitly). | **NEVER deleted by default restore.** Source restore leaves `.data/` completely intact. Restore `stateful-data/` onto `.data/` **only** via explicit DB rollback flag if local `0039` tests mutated `.data/worker-manager.db`. |
   | **Disposable / Regenerable Build & Cache Artifacts** | `./node_modules`, `./dist`, `./build`, `./.wrangler`, `./coverage`, `./tmp` | Excluded from tarball & SHA-256 manifest (captured via `bun.lock` + `package.json`). | Never wiped blindly unless rebuilding cleanly; regenerate with `npm run build` / `bun install --frozen-lockfile`. |

3. **Archive, Manifest, Migration Inventory & Per-Command Exit-Code Capture (Zero Masking):**
   ```bash
   # Executed from /app/applet WITHOUT `set -e` swallowing status of individual check commands:
   find /app/applet -maxdepth 1 # sanity check

   (
     cd /app/applet
     find . \
       \( -path './node_modules' -o -path './dist' -o -path './build' -o -path './.data' -o -path './.wrangler' -o -path './coverage' -o -path './tmp' \) -prune \
       -o -type f -print | LC_ALL=C sort > "${BASELINE_DIR}/baseline-filelist.txt"

     xargs -a "${BASELINE_DIR}/baseline-filelist.txt" -d '\n' sha256sum > "${BASELINE_DIR}/baseline-files.sha256"
     tar -czf "${BASELINE_DIR}/clareos-pre-t0-source.tar.gz" --files-from="${BASELINE_DIR}/baseline-filelist.txt"

     # Record exact pre-T0 migration inventory (expected 38 files: 0001..0038):
     ls -1 migrations/*.sql | LC_ALL=C sort > "${BASELINE_DIR}/migrations-inventory.txt"
     xargs -a "${BASELINE_DIR}/migrations-inventory.txt" -d '\n' sha256sum > "${BASELINE_DIR}/migrations-inventory.sha256"

     # Backup local stateful .data separately without modifying it (read-only copy if present & readable):
     if [ -d .data ] && [ -r .data ]; then
       mkdir -p "${BASELINE_DIR}/stateful-data"
       tar -czf "${BASELINE_DIR}/stateful-data/dot-data-pre-t0.tar.gz" .data
       sha256sum "${BASELINE_DIR}/stateful-data/dot-data-pre-t0.tar.gz" > "${BASELINE_DIR}/stateful-data/dot-data.sha256"
     else
       echo "SKIPPED_OR_UNREADABLE: $(ls -ld .data 2>&1 || true)" > "${BASELINE_DIR}/stateful-data-status.txt"
     fi
   )

   # Archive & Manifest Integrity Verification BEFORE running checks or edits:
   tar -tzf "${BASELINE_DIR}/clareos-pre-t0-source.tar.gz" >/dev/null
   tar -xzf "${BASELINE_DIR}/clareos-pre-t0-source.tar.gz" -C "${BASELINE_DIR}/verify-extract"
   (cd "${BASELINE_DIR}/verify-extract" && sha256sum -c "${BASELINE_DIR}/baseline-files.sha256" --quiet)

   # Run each baseline verification command individually and record EVERY exit code cleanly:
   : > "${BASELINE_DIR}/baseline-exitcodes.txt"
   BASE_FAILED=0
   run_baseline_check() {
     local name="$1"; shift
     local rc=0
     (cd /app/applet && "$@") > "${BASELINE_DIR}/logs/${name}.log" 2>&1 || rc=$?
     printf '%s=%d\n' "$name" "$rc" | tee -a "${BASELINE_DIR}/baseline-exitcodes.txt"
     if [ "$rc" -ne 0 ]; then BASE_FAILED=1; fi
   }

   run_baseline_check lint              npm run lint
   run_baseline_check migrations_check  npm run migrations:check
   run_baseline_check validate_wrangler npm run validate:wrangler
   run_baseline_check test              npm run test
   run_baseline_check build             npm run build

   # Fail baseline certification if ANY check exited non-zero:
   test "$BASE_FAILED" -eq 0
   ```
   - Notice every single command writes its own log (`logs/lint.log`, `logs/migrations_check.log`, etc.) and appends an explicit integer exit code (`lint=0`, `migrations_check=0`, `validate_wrangler=0`, `test=0`, `build=0`) to `baseline-exitcodes.txt`. Nothing can mask an earlier failure.

4. **Deterministic Non-Destructive Restore Protocol (`NO rm -rf .data`):**
   ```bash
   set -euo pipefail
   # 1. Verify backup archive checksum & filelist existence before modifying workspace:
   tar -tzf "${BASELINE_DIR}/clareos-pre-t0-source.tar.gz" >/dev/null

   # 2. Remove ONLY tracked-scope files added after Pre-T0 (leaves .data/, node_modules/, untracked env intact):
   (
     cd /app/applet
     find . \
       \( -path './node_modules' -o -path './dist' -o -path './build' -o -path './.data' -o -path './.wrangler' -o -path './coverage' -o -path './tmp' \) -prune \
       -o -type f -print | LC_ALL=C sort > "${BASELINE_DIR}/current-filelist.txt"
     comm -23 "${BASELINE_DIR}/current-filelist.txt" "${BASELINE_DIR}/baseline-filelist.txt" > "${BASELINE_DIR}/added-files.txt"
     xargs -r -a "${BASELINE_DIR}/added-files.txt" -d '\n' rm -f --

     # 3. Extract exact Pre-T0 files over workspace (NEVER touches .data/):
     tar -xzf "${BASELINE_DIR}/clareos-pre-t0-source.tar.gz" -C /app/applet

     # 4. Optional explicit DB rollback ONLY if restoring local SQLite state from pre-0039 test run:
     #    Never run automatically! Only when `--with-stateful-data` is explicitly requested:
     #    [ -f "${BASELINE_DIR}/stateful-data/dot-data-pre-t0.tar.gz" ] && tar -xzf "${BASELINE_DIR}/stateful-data/dot-data-pre-t0.tar.gz" -C /app/applet

     # 5. Post-restore verification (MUST return 0 diff & 0 checksum mismatch):
     sha256sum -c "${BASELINE_DIR}/baseline-files.sha256" --quiet
     find . \
       \( -path './node_modules' -o -path './dist' -o -path './build' -o -path './.data' -o -path './.wrangler' -o -path './coverage' -o -path './tmp' \) -prune \
       -o -type f -print | LC_ALL=C sort | diff -u "${BASELINE_DIR}/baseline-filelist.txt" -
   )
   (cd /app/applet && npm run migrations:check && npm run lint)
   ```

---

## 5. Corrected Staging Sequence (`Gate B2` — 11 Exact Steps)

**Target:** Worker `clareos-staging` + D1 `clareos-db-staging` (`wrangler.toml:60-85`). **Precondition:** Signed `Gate B1` and explicit `Gate B2` approval.

| Step | Action | Command / Mechanism Basis | Verification Gate & Stop Condition | Failure / Rollback Path |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Confirm `Gate B1` acceptance and `Gate B2` staging approval** | Verify signed `Gate B1` manifest, `T0` pre-`0039` (`REQUIRED_MIGRATIONS = 38`) artifact checksum, full `T0`–`T7` (`39`-migration) artifact, staging secrets (`ENCRYPTION_KEY`, `ENCRYPTION_KEY_PREVIOUS`), and `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID`. | Any failed local test, missing secret, or missing `Gate B2` sign-off **HALTS** staging immediately. | Fix locally (`Gate B1`) or obtain staging secrets/sign-off before Step 2. |
| **2** | **Deploy `T0` maintenance-mode Worker to staging** | From the preserved **`T0` pre-`0039` (`38`-migration)** release artifact, deploy to `clareos-staging` via `npx tsx scripts/deploy.ts --env=staging --mode=upgrade --skip-migrate` (`keep_vars = true`, default `CLAREOS_MAINTENANCE_MODE = "false"`). | `stage5Proof` verifies `38/38` applied migrations; `clareos-staging` deploys cleanly and `/api/health` returns `200` (`38/38`). | Roll back `clareos-staging` via Cloudflare Worker Versions / Rollbacks (`0001`–`0038` DB untouched). |
| **3** | **Verify `T0` and maintenance control** | Smoke check `T0` staging `/api/health` (`maintenance: false`), verify `CLAREOS_MAINTENANCE_MODE` var binding (`wrangler` / Dashboard), and verify normal read endpoint behavior prior to flipping maintenance on. | If `T0` health response lacks maintenance status field or cron handler lacks maintenance check, **HALT** before Step 4. | Fix `T0` locally (`Gate B1` re-verify) and re-deploy Step 2; DB remains untouched. |
| **4** | **Enable maintenance mode, verify HTTP `503`, verify cron/queue inactive, drain in-flight leases (`<= 45s`)** | Set `CLAREOS_MAINTENANCE_MODE = "true"` on `clareos-staging`; wait `45s` for any active `refresh_lock_until` / KV leases to clear; test protected API endpoints (`GET /api/accounts`, `POST /api/...`) return `503 MAINTENANCE_MODE_ACTIVE`; verify `GET /api/health` returns `200` (`maintenance: true`, `database: 'ready'`); confirm `queue` & `scheduled` handlers short-circuit and log `maintenance_skipped` without D1 writes. | Any non-health `/api/*` returning `200` or active write/cron activity **HALTS** immediately before Step 5. | Fix `T0` guard before proceeding; set `CLAREOS_MAINTENANCE_MODE = "false"` safely (`38/38` DB untouched). |
| **5** | **Export and verify D1 backup** | `npx wrangler d1 export clareos-db-staging --env staging --remote --output /tmp/clareos-db-staging-pre0039-${TS}.sql` + SHA-256 + non-empty SQL header/table-count validation. | Missing export file, zero bytes, or failed checksum **HALTS** Step 6 (`0039` DDL never starts without verified backup). | Re-run export and fix auth/network issue while maintenance stays `"true"`. |
| **6** | **Apply Migration `0039`** | Switch to full `Gate B1`-certified `T0`–`T7` (`39`-migration) workspace; run `npx tsx scripts/deploy.ts --env=staging --mode=migrate` (`apply-d1-migrations` applies `0039_*.sql` + `verify-d1-schema-post-migration`, **no Worker deploy**). | Stop immediately on SQL abort, missing index/table, or `_wm_migrations.status = 'failed'`. | Restore `clareos-db-staging` from Step 5 backup (or D1 Time Travel); keep `CLAREOS_MAINTENANCE_MODE = "true"` and fix `0039` locally before retry. |
| **7** | **Run approved remote Step 10 reconciliation** | Execute `npx tsx scripts/reconcile-oauth-0039.ts --env=staging` (`RemoteD1HttpAdapter` over `/query` API, `ORDER BY id ASC LIMIT 50` cursor on `oauth_reconciliation_runs`, excludes `connection_origin = 'broker'`, never mutates `authorized_account_ids_json`). | Stop immediately if run status is not `'completed'` or unrecoverable SQL error occurs. | Maintenance remains `"true"`; inspect `/tmp/clareos-reconcile-staging-*.json`, fix forward if needed, and **resume forward via `--resume`** (`--rollback-only` is restoring Step 5 backup). |
| **8** | **Execute Step 11 integrity assertions** | Reconciler runner (or `--verify-step11`) asserts `0` dangling `oauth_connection_id`, `0` invalid primary links, `0` `'running'`/`'failed'` reconciliation runs, `0` `oauth_confirm_commit_verifier` rows, `0` `_mig*`/`*_new` tables, `0` `GA-10` SQL FK orphan rows, and read-only `17/17` encrypted table coverage. | **ANY** non-zero assertion **HARD-BLOCKS** Step 9 Worker deployment! | Diagnose `oauth_reconciliation_issues` / invariant query while maintenance stays `"true"`; fix forward (`--resume`) or restore Step 5 backup before deploying Worker. |
| **9** | **Deploy upgraded Worker (`--mode=upgrade --skip-migrate`)** | Run `npx tsx scripts/deploy.ts --env=staging --mode=upgrade --skip-migrate`. `keep_vars = true` preserves `CLAREOS_MAINTENANCE_MODE = "true"`; `verify-d1-schema-post-migration` enforces `39/39` + Step 11 gate -> generates `stage5Proof` -> deploys `T0`–`T7` Worker -> `verifyLiveHealthEndpoint` confirms `200` (`maintenance: true`, `39/39`). | Failure of `stage5Proof`, deploy error, or `/api/health` failure aborts before lifting maintenance. | Keep `CLAREOS_MAINTENANCE_MODE = "true"`; roll back Worker version or patch forward cleanly (note pre-`0039` Worker cannot handle traffic on `0039` DB). |
| **10** | **Run remote staging checks, smoke tests & Stage 7 encryption drill** | Execute Staging-Only Category 4 verification (`TC-A-07` & `TC-B-01` & `TC-LCK-*` remote D1 `json_each` & multi-isolate contention benchmarks, `TC-MIG-03B` consecutive idempotency, real CF OAuth/broker/redirect flows using staging bypass/un-gate window) AND Stage 7 `rotateAllEncryptedSecrets()` -> `>= 15m` KV drain -> `retireLegacyD1AutoKey()` -> primary-only `verifyAllEncryptedSecrets()` (`17` tables / `28` pairs, `ok: true`). | Any `500 ATOMIC_COMMIT_*` on valid flow, redirect regression, D1 trigger CPU timeout, or `< 28` `verifiedPairs` blocks `Gate C`. | Fix defects, hold `ENCRYPTION_KEY_PREVIOUS` until `28/28` + `>= 15m` drain pass, re-verify Steps 10–11 on staging (`Gate B2` loop). |
| **11** | **Disable maintenance mode** | Only after Step 10 staging checks and encryption verification pass cleanly, set `CLAREOS_MAINTENANCE_MODE = "false"` on `clareos-staging` and verify normal live `200` API responses + `*/15` cron execution. | Watch logs/metrics for `ATOMIC_COMMIT_*`, `AUDIT_CONFIRM_*`, or `QUARANTINE_*` errors; **never promote to `Gate C` if anomalous**. | Flip `CLAREOS_MAINTENANCE_MODE = "true"` back on immediately if anomalies appear on staging. |

---

## 6. Corrected Production Sequence (`Gate C` — 11 Exact Steps)

**Target:** Worker `clareos` + D1 `clareos-db` (`wrangler.toml:1-59`). **Precondition:** Signed `Gate B1`, complete `Gate B2` staging evidence, green CI Stage A (`.github/workflows/deploy.yml`), and explicit `Gate C` production maintenance approval.

| Step | Action | Command / Mechanism Basis | Verification Gate & Stop Condition | Failure / Rollback Path |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Confirm `Gate B1`, `Gate B2`, CI Stage A, and `Gate C` approval** | Verify `Gate B1` & `Gate B2` staging receipts, green CI Stage A, approved production maintenance window, `T0` pre-`0039` (`38`-migration) artifact checksum, production `ENCRYPTION_KEY` + `ENCRYPTION_KEY_PREVIOUS` checklist, and operator `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID`. | Missing staging evidence, red CI, missing backup window, or missing `Gate C` sign-off **HALTS** immediately. | Hold production cutover until prerequisites pass. |
| **2** | **Deploy `T0` maintenance-mode Worker to production** | From preserved **`T0` pre-`0039` (`38`-migration)** release artifact, deploy to `clareos` via `npx tsx scripts/deploy.ts --env=production --mode=upgrade --skip-migrate` (`keep_vars = true`, `CLAREOS_MAINTENANCE_MODE = "false"`). | `stage5Proof` verifies `38/38`; `https://...` `/api/health` returns `200` (`38/38`, `maintenance: false`). | Roll back `clareos` Worker version via Cloudflare Workers Rollbacks (`0001`–`0038` prod DB untouched). |
| **3** | **Verify `T0` and maintenance control** | Inspect production `/api/health` maintenance capability & confirm `T0` Worker version active before initiating maintenance window. | Unverified `T0` health response **HALTS** Step 4. | Roll back `T0` deploy; abort maintenance start cleanly. |
| **4** | **Enable maintenance mode, verify HTTP `503`, verify cron/queue inactive, drain leases (`<= 45s`)** | Set `CLAREOS_MAINTENANCE_MODE = "true"` on `clareos`; wait `45s` lease drain; verify production `/api/*` returns `503 MAINTENANCE_MODE_ACTIVE` (`Retry-After: 60`), `/api/health` returns `200` (`maintenance: true`), and `queue`/`scheduled` handlers emit no D1 writes. | Any non-health `/api/*` mutation returning `200` or active cron write **HALTS** Step 5. | Restore `CLAREOS_MAINTENANCE_MODE = "false"` or keep maintenance on while fixing `T0` (`38/38` DB untouched). |
| **5** | **Export and verify D1 backup** | `npx wrangler d1 export clareos-db --remote --output /tmp/clareos-db-prod-pre0039-${TS}.sql` + SHA-256 + record Cloudflare D1 Time Travel bookmark timestamp. | Missing/empty SQL export or checksum mismatch **HALTS** Step 6 (`0039` DDL forbidden without verified backup). | Re-export cleanly before continuing; production traffic stays `503`. |
| **6** | **Apply Migration `0039`** | Switch to full `Gate B1`+`Gate B2`-certified `T0`–`T7` (`39`-migration) workspace; execute `npx tsx scripts/deploy.ts --env=production --mode=migrate` (`0039_*.sql` DDL + schema verification, **no Worker deploy**). | Stop on any SQL error, `inspectMigrationSqlSafety` drift, or `_wm_migrations` failure. | Keep `CLAREOS_MAINTENANCE_MODE = "true"`; restore `clareos-db` via Step 5 export / D1 Time Travel + rollback `T0` Worker only if post-`0039` recovery fails cleanly. |
| **7** | **Run approved remote Step 10 reconciliation** | Execute `npx tsx scripts/reconcile-oauth-0039.ts --env=production` (`ORDER BY id ASC LIMIT 50` cursor, read-only `authorized_account_ids_json`, broker rows isolated). | Stop immediately if `oauth_reconciliation_runs.status !== 'completed'` or unhandled API/SQL error occurs. | Production traffic stays blocked (`503`); diagnose `/tmp/clareos-reconcile-production-*.json` and **resume forward via `--resume`**, or restore Step 5 DB backup if unrecoverable. |
| **8** | **Execute Step 11 integrity assertions** | Verify `0` dangling `oauth_connection_id`, `0` invalid primary links, `0` `'running'`/`'failed'` runs, `0` `oauth_confirm_commit_verifier` rows, `0` `_mig*`/`*_new` tables, `0` `GA-10` SQL FK orphans, `0` `_wm_migrations` failures. | **ANY** violation **HARD-BLOCKS** Step 9 production Worker deploy. | Hold `CLAREOS_MAINTENANCE_MODE = "true"`; remediate forward or restore Step 5 backup before deploying Worker. |
| **9** | **Deploy upgraded Worker (`--mode=upgrade --skip-migrate`)** | Run `npx tsx scripts/deploy.ts --env=production --mode=upgrade --skip-migrate` (`keep_vars = true` retains `CLAREOS_MAINTENANCE_MODE = "true"`, `verify-d1-schema-post-migration` confirms `39/39` + Step 11 pass -> deploys `clareos` -> verifies `HTTPS` `/api/health`). | Non-HTTPS URL, failed `stage5Proof`, or failed `/api/health` aborts cutover before un-gating users. | Keep `CLAREOS_MAINTENANCE_MODE = "true"` (never leave un-migrated pre-`0039` code serving `0039` DB); fix forward or execute full DB+Worker backup restore. |
| **10** | **Run remote production read-only & health checks** | Under maintenance (before user traffic opens), verify `/api/health` (`39/39`, `ok: true`), re-verify Step 11 assertions `= 0` anomalies, and run read-only `verifyAllEncryptedSecrets()` (`17` tables / `28` pairs, `failedRecords === 0` using `ENCRYPTION_KEY` + `ENCRYPTION_KEY_PREVIOUS` dual-key check). *(Do NOT retire `ENCRYPTION_KEY_PREVIOUS` yet — retain `>= 15m` for KV tickets.)* | Any verifier row `> 0`, failed encryption record, or unhealthy endpoint **BLOCKS Step 11** (`CLAREOS_MAINTENANCE_MODE` stays `"true"`). | Keep maintenance enabled while investigating; restore Step 5 backup + `T0` if fatal regression found. |
| **11** | **Disable maintenance mode** | Set `CLAREOS_MAINTENANCE_MODE = "false"` on `clareos`; confirm live API/OAuth/redirect responses and clean telemetry; keep `ENCRYPTION_KEY_PREVIOUS` retained `>= 15m` until deferred key-retirement gate (`verifiedPairs === 28 && deferredActiveClaims === 0 && ok === true`) executes cleanly post-window. | Watch production logs for `ATOMIC_COMMIT_*`, `AUDIT_CONFIRM_*`, or `QUARANTINE_*`; **never** retire `ENCRYPTION_KEY_PREVIOUS` if `ok === false`. | Re-enable `CLAREOS_MAINTENANCE_MODE = "true"` immediately on unexpected regression (`< 5s` switch via Cloudflare Worker var). |

---

## 7. Updated Approval Matrix

**Non-Inferred Approval Rule:** Passing one gate **never** auto-authorizes any downstream gate or operational step. All approvals must be explicitly recorded by the user.

| Gate / Checkpoint | Prerequisites | Required Artifacts | Authorized Scope | Explicitly Forbidden |
| :--- | :--- | :--- | :--- | :--- |
| **`Gate A` — Design Approval** | • Consolidated `B.0.4`–`B.0.8` chain<br>• `READINESS_PLAN` + `GATE_A_CORRECTION_AUDIT` + this `B1_FINAL_CORRECTION_AUDIT` (`GA-01`..`GA-10`)<br>• Explicit `T8` sprint/PR choice | • User ratification of `GA-01`..`GA-10`<br>• Recorded `T8` scope decision (`bundled separately after T7` vs `deferred`) | • Execute corrected **Pre-`T0` Baseline** (§4.2)<br>• Implement `T0` (preserving `38`-migration artifact) + `T1`–`T7` (`+ T8` if approved) + Step 10/11 CLI runner locally | • Creating/running `0039` on staging/prod D1<br>• Deploying any Worker<br>• Deleting `.data/` during baseline/restore |
| **Sub-Approval `A.1`: Pre-`T0` Baseline Certification** *(Internal Check Before Editing `T0`)* | • User signed `Gate A` | • `/tmp/clareos-baselines/phase1fb-pre-t0-<ts>/` tarball, `baseline-files.sha256`, `migrations-inventory.sha256`, `stateful-data/`, per-command `baseline-exitcodes.txt` (`all 0`), verified extract check | • Begin file edits for `T0` (`REQUIRED_MIGRATIONS = 38`) and subsequent `T1`–`T7` implementation | • Starting edits before `baseline-exitcodes.txt` & `verify-extract` pass |
| **`Gate B1` — Local Implementation Acceptance** | • `T0` (`38`-mig snapshot preserved) + `T1`–`T7` implemented<br>• `0` tests left in `Implemented but Not Executed` or local `Proposed and Not Implemented` | • Clean `lint`, `validate:wrangler`, `migrations:check` (`39/39`, `[]` safety errors), `build`<br>• Full Vitest pass (`34`+`24`+`B.0.4`/`B.0.2`+`T0`+`RemoteD1HttpAdapter`+all regressions incl. `oauth-redirect*`)<br>• Local `verifyAllEncryptedSecrets` (`17/28`, `ok: true`) + SHA-256 diff | • Certify local codebase ready for staging review<br>• Prepare **Gate B2** staging readiness package | • Touching `clareos-staging`, `clareos-db-staging`, `clareos`, or `clareos-db` |
| **`Gate B2` — Staging Execution Authorization** | • Signed **`Gate B1`**<br>• Verified `clareos-staging` secrets (`ENCRYPTION_KEY`, `ENCRYPTION_KEY_PREVIOUS`) & `CLOUDFLARE_API_TOKEN`<br>• Explicit user sign-off | • Step 2 `T0` deploy receipt<br>• Step 4 `503` + cron-idle + `<= 45s` drain log<br>• Step 5 `clareos-db-staging` SQL backup + SHA-256<br>• Step 6 `--mode=migrate` + Step 7 `'completed'` + Step 8 Step 11 `100%` receipt<br>• Step 9 `--mode=upgrade --skip-migrate` + Step 10 remote latency/OAuth/`17x28` rotation + retirement receipt<br>• Step 11 un-gate verification | • Execute **11-Step Staging Sequence** (§5), starting with deploying `T0` (`38`-migration artifact) to `clareos-staging` and completing through Step 11 un-gate | • Touching production `clareos` or `clareos-db`<br>• Lifting staging maintenance before Step 10 + Step 11 pass |
| **Operational Sub-Checkpoints Inside `Gate B2` & `Gate C`** *(Operator Mandatory Pause Gates)* | • Explicitly part of authorized `Gate B2` / `Gate C` runbooks | 1. **Pre-DDL Backup Gate (Step 4→5):** Verify `503` + lease drain + valid D1 SQL export **before** Step 6 `--mode=migrate`.<br>2. **Pre-Upgrade Cutover Gate (Step 7→8→9):** Verify Step 10 `'completed'` & Step 11 `= 0` failures **before** `--mode=upgrade --skip-migrate`.<br>3. **Un-Gate & Key-Retirement Gate (Step 10→11):** Verify health & `28/28` before `CLAREOS_MAINTENANCE_MODE="false"` / retiring `ENCRYPTION_KEY_PREVIOUS` (`>= 15m` KV drain). | • Progress safely between sub-phases of an already-approved `Gate B2` or `Gate C` transition | • Bypassing backup, skipping Step 10/11, or retiring `ENCRYPTION_KEY_PREVIOUS` with `deferredActiveClaims > 0` |
| **`Gate C` — Production Authorization** | • Signed **`Gate B1` & `Gate B2`** with full Step 2–11 staging evidence<br>• Green CI Stage A (`deploy.yml`)<br>• Approved prod maintenance window & `ENCRYPTION_KEY_PREVIOUS` plan | • Step 2 `T0` deploy receipt<br>• Step 4 `503` + `<= 45s` drain proof<br>• Step 5 `clareos-db` SQL backup + D1 Time Travel timestamp<br>• Step 6–8 `0039` + Step 10 `'completed'` + Step 11 `100%`<br>• Step 9–10 prod `--mode=upgrade --skip-migrate`, `/api/health`, dual-key `verifyAllEncryptedSecrets` (`0` failed)<br>• Step 11 un-gate + post-window `28/28` retirement check | • Execute **11-Step Production Sequence** (§6), starting with deploying `T0` (`38`-migration artifact) to `clareos` and completing through Step 11 un-gate | • Running bare `wrangler deploy`<br>• Lifting maintenance before Step 10 & Step 11 pass<br>• Deleting `ENCRYPTION_KEY_PREVIOUS` before `28/28` + `>= 15m` drain |

---

## 8. Cross-Track Consistency Review

Every architectural invariant across `B.0.4` → `B.0.5` → `B.0.6` → `B.0.7` → `B.0.8`, `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md`, `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md`, and this `B.1` audit has been cross-checked:

1. **17/28 + 2 KV + 7 Encryption Verification States (`B.0.5`–`B.0.7`):** Preserved 100% identically (`17` D1 tables, `28` ciphertext-IV pairs including `cloudflare_turnstile_configs` PK `organization_id`, `application_installation_secrets` 4-column trigger-safe update, `project_git_triggers` shared `key_version`, and `2` transient KV prefixes `mfa_pending:${userId}` & `oauth_exchange:${sha256Hex}` with `>= 15m` `ENCRYPTION_KEY_PREVIOUS` overlap; `7` `PairVerificationClassification` states = `4` qualifying + `3` blocking; `retireLegacyD1AutoKey()` strictly requires `verifiedTables.length === 17 && verifiedPairs === 28 && deferredActiveClaims === 0 && failedRecords.length === 0 && tableErrors.length === 0 && ok === true`).
2. **Transaction, Claim, Audit & Quarantine Guarantees (`B.0.4`–`B.0.8`):** `PENDING -> CLAIMED -> CONSUMED | QUARANTINED | EXPIRED` (`30s` claim TTL, `<8s` renewal, `stmt_k` terminal scrub last), `oauth_confirm_commit_verifier` + `commit_manifest_json` + `last_oauth_claim_id`, `B08-01` exact audit-to-claim binding (`actor_user_id`, `organization_id`, `pendingTable`, `pendingId`, `claimId`, `commitEventId`), `B08-02` disjoint pre-claim vs. post-claim quarantine guards, and `B.0.4` 3-branch `refreshOAuthTokenWithLease()` (`45s`/`15s`/`10s`) are untouched and preserved in full.
3. **Broker vs. Direct OAuth Separation:** `connection_origin = 'broker'` remains strictly isolated across Migration `0039`, `broker_oauth_pending` (`scope_grant_status = 'unknown_omitted'`), `oauth_connection_id = NULL`, and Step 10 reconciliation (`COALESCE(connection_origin, 'direct') != 'broker'`).
4. **Migration `0039` + Deploy Tooling Parity:** Strategy B (`T0` pre-`0039` build → maintenance gate → `--mode=migrate` → `RemoteD1HttpAdapter` Step 10 → Step 11 with `GA-10` SQL FK checks → `--mode=upgrade --skip-migrate` with `GA-09` `/api/health` maintenance support → un-gate) aligns cleanly with `scripts/deploy.ts` without compromising `stage5Proof`, `keep_vars = true`, or `DISABLE_RUNTIME_MIGRATIONS = "true"`.
5. **`T8` Isolation Confirmed (`src/worker/services/sites-apps-service.ts:1684`):** Direct inspection confirms line `1684` queries `SELECT enabled, site_key, encrypted_secret FROM cloudflare_turnstile_configs WHERE organization_id = ? LIMIT 1` (with `.catch(() => null)` fallback) strictly for Turnstile readiness scoring in Sites & Apps onboarding. It has zero touchpoints with OAuth, pending claims, refresh leases, or `ENCRYPTED_D1_INVENTORY` (which correctly tracks `encrypted_secret_key` / `secret_key_iv`). Keeping `T8` decoupled from Migration `0039` (and explicitly deciding at Gate A whether to schedule `T8` immediately after `T7` or as a separate PR) preserves clean architectural boundaries.

---

## 9. Remaining Blockers and Unverified Assumptions

Even with the design ready for Gate A sign-off, the following items remain **unimplemented or unverified in live infrastructure** until execution reaches `Gate B1`, `Gate B2`, and `Gate C`:

1. **All Phase 1F-B Code & Test Artifacts Remain `[AUDIT-SPECIFIED / REQUIRED BEFORE GATE B1]` (Zero Implemented Today):**
   - `T0` (`CLAREOS_MAINTENANCE_MODE` HTTP/queue/cron guard, `T0` pre-`0039` `38`-migration release snapshot, `health-check.ts` maintenance support).
   - `T1` (`migrations/0039_*.sql` & `REQUIRED_MIGRATIONS = 39` + `d1-bootstrap.ts`), `T2` (`encryption-inventory.ts` & `encryption-rotation.ts`), `T3` (`cloudflare-api.ts` timeouts, `scope-response.ts`, `security.ts`), `T4` (`credentials.ts` 3-branch lease), `T5` (`oauth-pending-claims.ts`, `accounts.ts`, `broker.ts`, `cloudflare-integrations.ts`), `T6` (`auth-cleanup.ts`, `oauth-reconciliation.ts`), `T7` (UI provenance/sibling/error alignment), and `T8` (if scheduled alongside).
   - `scripts/reconcile-oauth-0039.ts` / `--mode=reconcile` (`RemoteD1HttpAdapter` over `/query` API + Step 11 assertions + `GA-10` SQL FK orphan checks + `verify-d1-schema-post-migration` Step 10/11 blocking gate).
   - `0/34` `B.0.6`/`B.0.7` Vitest tests, `0/24` `B.0.8` Vitest tests, `B.0.4`/`B.0.2` tests, `T0` maintenance tests, and `RemoteD1HttpAdapter` tests exist in `tests/` today.
2. **Permission Note on Local `.data/` (`[VERIFIED]`):** `.data/` is currently `root:root 700`. Whoever executes the Pre-`T0` Baseline procedure (§4.2) must ensure sufficient read privilege if `.data/` exists (and note our corrected procedure handles unreadable `.data/` non-destructively while logging `stateful-data-status.txt`).
3. **Unverified Live Cloudflare D1 & Worker Runtime Assumptions (`[UNVERIFIED REMOTE RUNTIME]` — Must Be Proved in `Gate B2` Staging):**
   - Remote D1 `json_each(commit_manifest_json)` trigger execution latency on grants spanning `100+` selected accounts inside `DB.batch()`.
   - Worker outbound probe concurrency (`<= 3` concurrent probes) and `12s`/`6s` HTTP timeouts fitting safely inside `30s` claim / `45s` refresh leases and Cloudflare Worker subrequest budgets.
   - Remote Cloudflare D1 REST `/query` HTTP API latency & rate-limit behavior under `LIMIT 50` Step 10 cursor batches for large organizations (must ensure `CLOUDFLARE_API_TOKEN` has `D1:Edit` permission in CI/operator runner).
   - Permanent No-2PC upstream boundary (`B.0.4:116`) when Cloudflare rotates a single-use refresh token milliseconds before socket timeout or Worker isolate eviction.
   - One-way post-`0039` DDL boundary (post-commit rollback requires Step 5 D1 backup / Time Travel restore).

---

## 10. Non-Authorization Boundary & Direct End Answers

### Explicit Statement of What This Audit Does Not Authorize
This document (`PHASE_1F_B_GATE_A_B1_FINAL_CORRECTION_AUDIT.md`) is a **read-only design verification and correction report only**. It **does NOT**:
- Grant Gate A sign-off by itself (explicit user approval is still required to ratify Gate A and begin Pre-`T0` baseline & local implementation).
- Authorize creating or executing Migration `0039`.
- Authorize modifying any file in `src/`, `tests/`, `scripts/`, `migrations/`, `wrangler.toml`, or `.github/workflows/`.
- Authorize creating baseline snapshots or running SQL/builds/tests right now.
- Authorize `Gate B1`, `Gate B2` (staging execution), or `Gate C` (production execution).
- Grant access to `ClareOS/auth` or `ClareOS/api`.

### Clear Direct End Answers

1. **Is Gate A ready for approval?**  
   **Yes — `READY FOR GATE A APPROVAL`** *(bound by all consolidated corrections `GA-01` through `GA-10`, including `GA-06` non-circular gate boundaries, `GA-07` `RemoteD1HttpAdapter` Step 10/11 specification + `scripts/deploy.ts` requirements, `GA-08` non-destructive Track C baseline/exit-code procedure, `GA-09` `T0` pre-`0039` artifact & `/api/health` maintenance contract, `GA-10` remote SQL FK checks, and an explicit Gate A scheduling decision on `T8`). Explicit user ratification is required before starting Pre-`T0` / `T0`.*
2. **Is Migration `0039` implementable?**  
   **Design-wise yes; execution-wise NOT YET AUTHORIZED.** Once the user signs off on **Gate A** and completes the **Pre-`T0` Baseline Snapshot** (§4.2) and **`T0`** pre-`0039` (`38`-migration) artifact checkpoint, Migration `0039` is fully specified (`B.0.4`–`B.0.8`) and cleanly implementable locally (`T1`) alongside `T2`–`T7`.
3. **Is staging execution authorized?**  
   **No.** Staging execution against `clareos-staging` / `clareos-db-staging` requires passing **`Gate B1`** locally AND obtaining separate explicit user sign-off at **`Gate B2`**.
4. **Is production execution authorized?**  
   **No.** Production execution against `clareos` / `clareos-db` requires passing **`Gate B1`**, completing all 11 staging steps under **`Gate B2`** with verified artifacts, passing CI Stage A, and obtaining separate explicit user sign-off at **`Gate C`**.

### Read-Only Safety Confirmation Checklist

| Safety Boundary Check | Verified Status |
| :--- | :--- |
| Modified `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md` or `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md`? | **No** |
| Created or modified Migration `0039`? | **No** |
| Modified any source (`src/`), tests (`tests/`), migrations (`0001`–`0038`), scripts (`scripts/`), or configs? | **No** |
| Executed SQL, migrations, Step 10 reconciliation, snapshots, builds, or deployments? | **No** |
| Accessed `ClareOS/auth` or `ClareOS/api` or created Git history? | **No** |
| Created `PHASE_1F_B_GATE_A_B1_FINAL_CORRECTION_AUDIT.md` as the sole new file? | **Yes** |
