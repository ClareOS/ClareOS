# ClareOS Phase 1F-B — T0–T5 Implementation Specification

**Document Status:** Strictly Read-Only Implementation Specification & Engineering Blueprint — **Plan Only (`0` Code Changes Applied)**  
**Authoritative Design Chain:** `B.0.4` → `B.0.5` → `B.0.6` → `B.0.7` → `B.0.8` *(incorporating preserved `B.0.2`/`B.0.3` DDL/trigger baselines and Gate A B.1 resolutions `GA-01`–`GA-10`)*  
**Prior Gate A / Baseline Foundation:**  
- `PHASE_1F_B_IMPLEMENTATION_READINESS_PLAN.md`  
- `PHASE_1F_B_GATE_A_CORRECTION_AUDIT.md`  
- `PHASE_1F_B_GATE_A_B1_FINAL_CORRECTION_AUDIT.md`  
- Certified Pre-`T0` Baseline Snapshot: `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/` (`PHASE_1F_B_PRE_T0_BASELINE_CERTIFICATION.md`)  
**Target Deliverable:** `PHASE_1F_B_T0_T5_IMPLEMENTATION_SPECIFICATION.md` *(sole file created in this pass)*  
**Strict Mutation & Scope Boundary:** Zero modifications were made to `src/`, `tests/`, `migrations/0001`–`0038`, `scripts/`, `wrangler.toml`, `server.ts`, `package.json`, or prior `PHASE_1F_*` reports. No tests, typechecks, builds, migrations, or deployments were executed. `ClareOS/auth` and `ClareOS/api` were not accessed.

---

## Epistemic Status Legend

- **`[EXISTING]`** — Directly observed and line-verified on disk in `/app/applet`.
- **`[PROPOSED]`** — Architecture, DDL, trigger, TypeScript, script, or config change specified here for implementation under `Gate B1` — **not yet written to source or migration files**.
- **`[PROPOSED_NOT_IMPLEMENTED]`** — Acceptance test case from `B.0.2`, `B.0.4`, `B.0.6`, `B.0.7`, `B.0.8`, or `T0` with `0` matching implementation or execution in `tests/`.
- **`[UNVERIFIED]`** — Runtime behavior not verifiable locally in a read-only planning pass (e.g., live Cloudflare D1 trigger latency, Worker CPU/subrequest budgets, real staging/production `DB.batch()` behavior, unexecuted Vitest passes).

---

## 1. Executive Summary & Readiness Verdict

### Readiness Verdict: **`READY FOR CONTROLLED T0–T5 IMPLEMENTATION (TARGETING GATE B1)`**

The current repository holds a clean **38-migration** baseline (`0001_initial.sql` through `0038_cloudflare_oauth_permissions.sql`), verified by a certified non-Git Pre-`T0` baseline snapshot. Every structural prerequisite, exact file anchor, function contract, SQL DDL/trigger invariant, deployment guardrail (`GA-06`–`GA-10`), and test mapping required to implement Phase 1F-B (`T0`–`T5`) cleanly against the actual ClareOS codebase is specified below without invention.

### Scope Reconciliation (`T0`–`T5` Spec vs. Earlier `T0`–`T8` Plan)

To avoid numbering confusion between earlier readiness audits (`T0`–`T8`) and the active implementation track (`T0`–`T5`), every task ID maps strictly as follows:

| Active Spec Track (`T0`–`T5`) | Equivalent `READINESS_PLAN` Task(s) | Exact Scope Covered | Execution Gate Target |
| :--- | :--- | :--- | :--- |
| **`T0` — Maintenance Mode Transition** | `T0` + `GA-06` / `GA-07` / `GA-09` / `GA-10` | `CLAREOS_MAINTENANCE_MODE` fail-closed guards across Worker `fetch` (preserving `/api/health` HTTP `200` compatibility), `scheduled` crons, `queue` consumers (`defer` vs `retry`), `server.ts` parity, pre-`0039` `38`-migration `T0` snapshot isolation, and `scripts/deploy.ts` / `scripts/reconcile-oauth-0039.ts` guards. | `Gate B1` (code/tests) → `Gate B2` (staging) → `Gate C` (prod) |
| **`T1` — Migration `0039`** | `T1` + Step 10/11 Core | `migrations/0039_*.sql` Steps 1–9 DDL, table rebuilds, additive `ALTER TABLE`s (**29** new columns across 3 tables + 2 new persistent tables + 1 zero-row verifier table), **17 triggers**, `d1-bootstrap.ts` (`REQUIRED_MIGRATIONS` #39 + `performBootstrap()` parity), and `oauth-reconciliation.ts` (Step 10 cursor reconciler + Step 11 assertions incl. `GA-10` remote SQL FK checks). | `Gate B1` (local SQLite) → `Gate B2` (staging D1) → `Gate C` (prod D1) |
| **`T2` — Atomic Direct & Broker OAuth Confirmation** | `T5` + `T3` helpers (`scope-response.ts`, `security.ts`) | Shared `oauth-pending-claims.ts` (`acquirePendingClaimLease`, `extendPendingClaimLease`, `releasePendingClaimLease`, `buildDirectConfirmBatch`, `buildBrokerConfirmBatch`, `buildPendingQuarantineBatch`), strict Zod payload schemas, 6-step junction lifecycle across all direct/broker callers (`accounts.ts`, `broker.ts`, `cloudflare-integrations.ts`), strict `normalizeDirectOAuthScopeStatus()`, sibling/primary connection endpoints (`admin` RBAC), and broker revocation scrub (`broker-installation.ts`). | `Gate B1` (local) → `Gate B2` (staging) |
| **`T3` — D1 Distributed OAuth Refresh Leases** | `T3` + `T4` (`credentials.ts`, timeouts) | Explicit 3-branch `refreshOAuthTokenWithLease()` (`cloudflare_oauth_connections`, unlinked legacy `cloudflare_accounts`, broker `cloudflare_accounts`), `45s` D1 CAS `refresh_lock_id` TTL, synchronous `<15s` Checkpoint A/B renewal, bounded `10s` wait polling (`409 OAUTH_REFRESH_IN_PROGRESS`), `AbortController` timeouts (`12s`/`5s`/`8s`/`6s`, `0` retries) in `cloudflare-api.ts` & `broker-installation.ts`, No-2PC token preservation, and route wiring. | `Gate B1` (local) → `Gate B2` (staging) |
| **`T4` — Encryption Inventory & Rotation Integrity** | `T2` + `T6` (`encryption-inventory`, `encryption-rotation`, `auth-cleanup`) | Unified `ENCRYPTED_D1_INVENTORY` (**17 D1 tables / 28 ciphertext-IV pairs** + **2 KV prefixes**), fail-closed `listRowsStrict()`, 7-state `PairVerificationSummary` completeness (`verifiedTables === 17 && verifiedPairs === 28 && deferredActiveClaims === 0`), special cases (`cloudflare_turnstile_configs` PK `organization_id`, `application_installation_secrets` trigger, `project_git_triggers` shared `key_version`, `broker_installations` `[REVOKED]`), `retireLegacyD1AutoKey()` hard gate, `>= 15m` KV drain window, and bounded `auth-cleanup.ts` retaining live `CLAIMED` rows & `oauth_reconciliation_issues`. | `Gate B1` (local) → `Gate B2` (staging drill) |
| **`T5` — Security Acceptance & Regression Testing** | All `B.0.6`/`B.0.7` (`34`), `B.0.8` (`24`), `B.0.4`/`B.0.2`/`T0` + Regressions | Author and run all **58** (`34 + 24`) required new security tests + `T0`/`B.0.4`/`B.0.2`/`GA` tests, and verify `0` regressions across all existing Vitest suites (`67` test files currently on disk, notably redirect URI, OAuth PKCE/permissions, broker, encryption, D1 migration/deploy hardening). | Mandatory for `Gate B1` |
| *Out of Core `T0`–`T5` Scope (`T7`)* | `READINESS_PLAN T7` | Frontend UI provenance badges, quarantine banners, sibling connection list, and `Set Primary Connection` UI (`src/components/integrations/CloudflareOAuthPanel.tsx`, `src/components/AccountsView.tsx`). Additive over `T2`/`T3` DTOs; does not block backend/migration invariants. | Optional parallel or immediate follow-on before UI rollout |
| *Isolated Separate PR (`T8`)* | `READINESS_PLAN T8` | Pre-existing Turnstile column bug at `src/worker/services/sites-apps-service.ts:1684` (`encrypted_secret` vs `encrypted_secret_key`). Must NOT be mixed into Migration `0039`. | Separate PR |

### Summary of Verified Pre-`0039` Repository Baseline (`[EXISTING]`)
- `migrations/`: **38** SQL files (`0001_initial.sql` .. `0038_cloudflare_oauth_permissions.sql`), matching `REQUIRED_MIGRATIONS.length === 38` (`src/worker/d1-bootstrap.ts:4-43`). Zero `0039_*.sql` files exist.
- `wrangler.toml`: `keep_vars = true`, `DISABLE_RUNTIME_MIGRATIONS = "true"` across default, `production` (`clareos` / `clareos-db`), `staging` (`clareos-staging` / `clareos-db-staging`), and `preview` (`clareos-preview` / `clareos-db-preview`). No `CLAREOS_MAINTENANCE_MODE` variable or middleware exists today.
- `src/runtime/d1-sqlite.ts:192-215`: `LocalD1Database.batch()` rolls back **only on SQLite exceptions**, not on `meta.changes === 0`.
- `src/runtime/queue-local.ts:293-331`: `LocalQueue` increments `attempt` on `controls.retry()` and dead-letters after `maxDeliveryAttempts` (`3`), whereas `controls.defer({ delaySeconds })` reschedules **without** incrementing `attempt`.
- `scripts/deployment/health-check.ts:36-70`: `verifyLiveHealthEndpoint()` strictly asserts `response.status === 200`, `payload.ok === true`, `payload.status === 'healthy'`, and `payload.database === 'ready'`.
- `scripts/deployment/migrations.ts:421-438`: `runD1SchemaIntegrityAudit()` skips `PRAGMA foreign_key_check` on remote D1 (`SQLITE_AUTH`).
- `tests/`: **67** total Vitest files on disk (`56` `.test.ts` + `10` `.test.tsx` in `tests/`, plus `src/worker/security-autokey.test.ts`); **0/34** (`B.0.6`/`B.0.7`) and **0/24** (`B.0.8`) Phase 1F-B acceptance tests exist today.

---

## 2. Exact File-by-File Implementation Map

### 2.1 New Files to Create (`[PROPOSED]`)

| Target File Path | Task | Purpose & Architectural Role |
| :--- | :--- | :--- |
| **`migrations/0039_oauth_connection_lifecycle_hardening.sql`** | `T1` | Forward Migration `0039` (Steps 1–9 DDL, table rebuilds, `ALTER TABLE`s, `F1`–`F5` deterministic backfill, and all **17** triggers). Exact slug resolved consistently with `REQUIRED_MIGRATIONS`. |
| **`src/worker/services/oauth-pending-claims.ts`** | `T2` | Canonical direct/broker pending OAuth service: `pendingAccountsPayloadSchema`, `acquirePendingClaimLease()`, `extendPendingClaimLease()`, `releasePendingClaimLease()`, `buildDirectConfirmBatch()`, `buildBrokerConfirmBatch()`, `buildPendingQuarantineBatch()`, and `commit_manifest_json` builders. |
| **`src/worker/services/oauth-reconciliation.ts`** | `T1` | Resumable Step 10 reconciler (`runOAuthStep10Reconciliation`, `cursor`-paginated `ORDER BY id ASC LIMIT 50` over direct connections) and Step 11 read-only invariant assertion runner (`runOAuthStep11Assertions` incl. `GA-10` SQL FK orphan checks). |
| **`src/worker/services/encryption-inventory.ts`** | `T4` | Single authoritative `ENCRYPTED_D1_INVENTORY` registry (**17 D1 tables / 28 ciphertext-IV pairs** + **2 transient KV prefixes**) and `PairVerificationClassification` / `PairVerificationSummary` types & parity assertions. |
| **`scripts/deployment/remote-d1-adapter.ts`** | `T0`/`T1` | `RemoteD1HttpAdapter` implementing `D1DatabaseLike` (`src/worker/types.ts`) via Cloudflare D1 `/query` REST endpoint (`cloudflare-api.ts:1165-1196` pattern) with `30s` `AbortController`, parameterized `{ sql, params }`, and `3`-retry bounded backoff for idempotent/read queries. |
| **`scripts/reconcile-oauth-0039.ts`** | `T0`/`T1` | CLI entrypoint for remote D1 Step 10 + Step 11 (`--env=staging\|production`, `--resume`, `--dry-run`), binding `acquireDeployLock()`, `resolveAndVerifyLiveEnvironmentAsync()`, maintenance check, `oauth-reconciliation.ts`, and `verifyAllEncryptedSecrets()` read-only scan. |
| **`tests/phase1fb-maintenance-mode.test.ts`** | `T5` (`T0`) | Unit/integration checks for `T0` HTTP `503 MAINTENANCE_MODE_ACTIVE`, `/api/health` `200` contract, `scheduled` skip, `queue` non-DLQ `defer`/`retry`, and `GA-07`/`GA-09`/`GA-10` deployment script gates. |
| **`tests/phase1fb-migration-0039.test.ts`** | `T5` (`T1`) | `TC-MIG-01..02`, `TC-MIG-03A` (DDL, `inspectMigrationSqlSafety`, `_wm_migrations`, dirty Step 3/4 rebuild), `TC-MIG-03B` (Step 10 crash/resume + consecutive idempotency + Step 11 + `RemoteD1HttpAdapter` parity). |
| **`tests/phase1fb-pending-transactions.test.ts`** | `T5` (`T2`) | `TC-A-01..10` atomic `DB.batch()` rollback, verifier `0`-row partial checks, `B6-a`/`B6-b` `RAISE(IGNORE)` lease loss, broker multi-account & direct->broker conversion, mid-probe installation revocation. |
| **`tests/phase1fb-quarantine-races.test.ts`** | `T5` (`T2`) | `TC-B-01..09` live-claim quarantine races, concurrent `GET /pending` vs `POST /confirm`, expired claim quarantine block, recoverable `409` lease release, expired row `404` non-quarantine, cleanup skips/retention. |
| **`tests/phase1fb-audit-claim-binding.test.ts`** | `T5` (`T2`) | `A01`–`A12` (`B08-01`) exact `(pendingTable, pendingId, org, actor_user_id, claimId)` binding, duplicate claim audit block (`A10b`), orphan audit block (`A10c`), `A11` non-confirm & `A12` failure exemptions. |
| **`tests/phase1fb-quarantine-guards.test.ts`** | `T5` (`T2`) | `B01`–`B12` (`B08-02`) unified pre-claim vs post-claim `quarantine_reason` split, terminal/expired/reason guards, direct `'unknown_unconfirmed'` vs broker `'unknown_omitted'`, stale-caller rejection. |
| **`tests/phase1fb-refresh-leases.test.ts`** | `T5` (`T3`) | `TC-LCK-01..06` 3-branch CAS lease locking, `45s` TTL, `<15s` Checkpoint A/B renewal, `10s` wait timeout `409`, Branch 2 promotion fence, Branch 3 broker serialization, `12s`/`5s`/`8s`/`6s` HTTP timeouts, `0` retries, ciphertext preservation. |
| **`tests/phase1fb-scope-provenance.test.ts`** | `T5` (`T2`) | `TC-PRV-01..02` all 10 scope provenance cases (direct vs broker isolation), malformed JSON fail-closed, `full`+`missing>0` downgrade, 0-acct connection `'unknown_unconfirmed'`, no connection-level upgrades. |
| **`tests/phase1fb-encryption-inventory.test.ts`** | `T5` (`T4`) | `TC-ENC-01..15` (`17/28` schema-drift parity, full `v1->v2` rotation, empty/nullable/sentinel classification, `listRowsStrict()` fail-closed, half-null/unpaired sentinel block, `CLAIMED` deferral, turnstile/git/app-secrets special cases, KV `>= 15m` overlap, `retireLegacyD1AutoKey()` gate). |
| **`tests/phase1fb-junction-isolation-rbac.test.ts`** | `T5` (`T1`/`T2`/`T4`) | `TC-ISO-01..02`, `TC-PRI-01..04`, `TC-RBAC-01`, `TC-CLN-01` cross-org composite FKs, Trigger `9.4` direct pointer guard, `DELETE FROM users` cascade, sibling-aware account `DELETE`, admin-only RBAC on `select-connection`/siblings, bounded `500`-row `auth-cleanup`. |

### 2.2 Existing Files to Modify (`[EXISTING]` → `[PROPOSED]`)

| File Path (`[EXISTING]`) | Task(s) | Exact Pre-`0039` Anchors Verified | Required Changes Summary |
| :--- | :--- | :--- | :--- |
| **`src/worker/types.ts`** | `T0`, `T2`, `T3` | `WorkerEnv` (`:1-140`), `D1DatabaseLike` | Add `CLAREOS_MAINTENANCE_MODE?: string`; add provenance/lease DTO fields where shared in Worker types. |
| **`wrangler.toml`** | `T0` | `[vars]` lines across default/`:50`, `production`, `staging`, `preview` (`keep_vars = true`, `DISABLE_RUNTIME_MIGRATIONS = "true"`) | Document/ensure `CLAREOS_MAINTENANCE_MODE = "false"` default (kept safe via `keep_vars = true` + `wrangler secret put` / `--var` toggle during maintenance windows). |
| **`src/worker/cloudflare-entry.ts`** | `T0` | `fetch()`, `scheduled()`, `queue()` handlers | Gate `fetch` routes (`/api/*` except `/api/health`, `/_proxy-gateway/*`, `/.well-known/*`), `scheduled()`, and `queue()` with `isMaintenanceModeEnabled(env)`. |
| **`src/worker/index.ts`** | `T0` | `GET /api/health` (`:167-250`), `runScheduledSyncTasks()`, `handleQueueBatch()` | Exempt `/api/health` keeping `ok: true, status: 'healthy', database: 'ready'` + additive `maintenance: boolean`; add defense-in-depth `isMaintenanceModeEnabled` inside `runScheduledSyncTasks` & `handleQueueBatch` (using `defer` / CF `retry`, never `ack`). |
| **`server.ts`** | `T0` | Local Node/Express server HTTP gateway & `setInterval` scheduled sync | Mirror `CLAREOS_MAINTENANCE_MODE` check on non-health `/api/*` & `/_proxy-gateway/*` and skip local 15m sync interval when enabled. |
| **`scripts/deploy.ts`** | `T0`, `T1` | `executeDeployPlan` (`:135-196, :520-525, :589, :653-665`), `DeployMode` | Add `--mode=reconcile` (or enforce `reconcile` check in `verify-d1-schema-post-migration` when `REQUIRED_MIGRATIONS.length >= 39`), require live `CLAREOS_MAINTENANCE_MODE` in `--mode=migrate` on existing DBs, wire `runOAuthStep11Assertions()` (`GA-10`). |
| **`scripts/deployment/validation.ts`** | `T0`, `T1` | `DeployMode` (`:5`), `inspectMigrationSqlSafety` | Support `'reconcile'` mode if added to CLI; preserve strict migration safety rules. |
| **`scripts/deployment/migrations.ts`** | `T0`, `T1` | `runD1SchemaIntegrityAudit` (`:388-452`, `SQLITE_AUTH` skip `:426-431`) | Invoke `GA-10` explicit SQL FK orphan checks when targeting remote D1 (`PRAGMA foreign_key_check` fallback) + Step 11 invariant checks. |
| **`scripts/deployment/health-check.ts`** | `T0` | `validateLiveHealthPayload()` (`:36-70`) | Preserve compatibility with additive `maintenance?: boolean` (and optionally accept `status === 'maintenance'` if ever chosen; keeping `status: 'healthy'` + `maintenance: true` requires minimal churn). |
| **`src/worker/d1-bootstrap.ts`** | `T1` | `REQUIRED_MIGRATIONS` (`:4-43`, 38 entries), `performBootstrap()` (`:3935-4534`) | **After** freezing pre-`0039` `T0` snapshot: append `'0039_oauth_connection_lifecycle_hardening.sql'` as #39; mirror 0039 tables, columns, indexes, and 17 triggers inside `performBootstrap()` safely. |
| **`src/integrations/cloudflare/oauth/scope-response.ts`** | `T2` | `normalizeStoredScopeGrantStatus` (`:298-353`) | Replace with fail-closed `normalizeDirectOAuthScopeStatus()` & `normalizeScopeStringArray()` (`B.0.4` §4.2). |
| **`src/worker/security.ts`** | `T2` | `recordAuditLog` (`:1475-1577`), `SENSITIVE_AUDIT_KEY_RE` (`:1502-1533`) | Export deterministic `sanitizeAuditDetails()` (used inside `buildDirectConfirmBatch`/`buildBrokerConfirmBatch`) and `buildQuarantineEvidenceJson()` strict 8-key allowlist (`B.0.4:755-765`). |
| **`src/worker/cloudflare-api.ts`** | `T3` | `exchangeOAuthCode` (`:485-535`), `refreshOAuthToken` (`:537-579`), `getOAuthUserInfo` (`:581-590`), `revokeOAuthToken` (`:592-617`), probes (`:621-680`, `:1150-1210`) | Add internal `fetchWithTimeout()` (`AbortController`, `clearTimeout` in `finally`, cancel unread body on abort): `12_000ms` (`exchange`, `refresh`), `5_000ms` (`getOAuthUserInfo`), `8_000ms` (`revoke`), `6_000ms` (probes); `0` auto-retries on OAuth calls. |
| **`src/worker/services/broker-installation.ts`** | `T2`, `T3` | `revokeInstallation` / scrub (`:1012-1052`), broker client helper (`:1150-1260`) | Scrub `claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL, access_token_iv = '', encrypted_refresh_token = NULL, refresh_token_iv = NULL` alongside `[REVOKED]`; expose `createBrokerClient(env, { timeoutMs: 12_000 })`. |
| **`src/worker/services/credentials.ts`** | `T2`, `T3` | `inFlightTokenRefreshes` (`:70`), `performOAuthTokenRefresh` (`:118-533`), `CloudflareAccountRow` & `sanitizeAccountForClient` (`:700-946`) | Remove isolate-only Map; implement 3-branch `refreshOAuthTokenWithLease()` (`45s` TTL, `<15s` checkpoints, `10s` wait loop, Class A/B/C handling, `finally` release); extend `CloudflareAccountRow` + sanitizer with provenance fields. |
| **`src/worker/routes/accounts.ts`** | `T2`, `T3` | OAuth init (`:238,251`), quick-connect (`:818-1205`), token/bulk (`:455,612,2625,3338`), `/pending` & `/confirm` (`:2075-2456`), `PATCH` (`:2574-2780`), disconnect/delete (`:3611,3689-3707`) | Use `target_account_id`; replace `parsePendingAccountsPayload` with strict Zod + `buildPendingQuarantineBatch()`; enforce `CLAIMED` lease + `buildDirectConfirmBatch()` (remove `:2423`); refactor all 6-step junction callers; route quick-connect refresh via `refreshOAuthTokenWithLease()`; sibling-check `DELETE`; add admin-only sibling list & `POST /api/accounts/:id/select-connection`. |
| **`src/worker/routes/broker.ts`** | `T2` | `upsertBrokerCloudflareAccount` (`:307`), callbacks (`:1343`), `/pending` & `/confirm` (`:1630-1877`) | Strict broker isolation (`connection_origin='broker'`, `'unknown_omitted'`); Zod + quarantine batches; `CLAIMED` lease + probes + `buildBrokerConfirmBatch()` (remove `:1862`); demote direct primary link before broker switch. |
| **`src/worker/routes/cloudflare-integrations.ts`** | `T2`, `T3` | `normalizeScopeGrantStatusForCompare` (`:346-368`), callback (`:1676-1687, 1881, 1918, 2159, 2210`), `/refresh` (`:2548-2885`), `/disconnect` (`:2909-2990`), `/revoke` (`:2993-3127`) | Use `normalizeDirectOAuthScopeStatus()`; remove implicit `subject_id` overwrite (`:1676-1687`, require explicit `connectionId` for reauth); use 6-step junction lifecycle; delegate `/refresh` to Branch 1 `refreshOAuthTokenWithLease()`; demote/mark `'disconnected'`/`'revoked'` junction links on `/disconnect` & `/revoke`; expose provenance DTOs. |
| **`src/worker/services/encryption-rotation.ts`** | `T4` | `listRowsSafe` (`:118-128`), `verifyAllEncryptedSecrets` / `rotateAllEncryptedSecrets` (`:160-526`), `retireLegacyD1AutoKey` (`:544-598`) | Consume `ENCRYPTED_D1_INVENTORY` (17 tables / 28 pairs); replace `listRowsSafe()` with `listRowsStrict()`; 7-state `PairVerificationSummary`; sentinel IV normalization (`''`); `CLAIMED` deferral; special cases (turnstile/app-secrets/git-triggers/broker); strict `retireLegacyD1AutoKey()` gate. |
| **`src/worker/services/auth-cleanup.ts`** | `T4` | `cleanupExpiredAuthRecords` (`:64-253`) | Add bounded (`LIMIT 500`, max `10` loops) cleanup for `cloudflare_oauth_pending`, `broker_oauth_states`, `broker_oauth_pending` (`7d` quarantined, `24h` consumed, expired incl. orphan crash claims; skip active `CLAIMED` rows; keep `oauth_reconciliation_issues`). |
| **`src/types/api.ts`** | `T2`, `T3` | `CloudflareAccount`, OAuth connection DTO types | Add optional/canonical provenance & discrepancy fields (`scopeResponseProvenance`, `scopeConfirmedByProvider`, `needsUserAttention`, `lostScopes`, `extraScopes`, `rejectedScopes`, `connectionLabel`, sibling connection type) without breaking existing consumers. |

### 2.3 Explicitly Unmodified / Out-of-Scope Files (`[EXISTING]`)

- `migrations/0001_initial.sql` through `migrations/0038_cloudflare_oauth_permissions.sql` — historical migrations are immutable.
- `src/worker/routes/auth.ts` (`:1661-1667` `mfa_pending:${userId}`, `:3261-3267` `oauth_exchange:${sha256Hex}`) — no `0039` code change; governed operationally by the `>= 15 minute` `ENCRYPTION_KEY_PREVIOUS` overlap window.
- `src/worker/services/sites-apps-service.ts:1684` (`T8`) — Turnstile column bug (`encrypted_secret` -> `encrypted_secret_key`), explicitly isolated for a separate PR.
- `src/components/integrations/CloudflareOAuthPanel.tsx` & `src/components/AccountsView.tsx` (`T7`) — UI alignment tracked separately from core backend `T0`–`T5` invariants.
- External `ClareOS/auth` and `ClareOS/api` repositories — out of bounds.

---

## 3. Function-Level Changes (`T0`–`T4` Specifications; `T5` Detailed in Section 7)

### 3.1 `T0` — Maintenance Mode Transition & Safe Deployment Tooling (`GA-06`, `GA-07`, `GA-09`, `GA-10`)

1. **`src/worker/types.ts` & `src/worker/cloudflare-entry.ts` — `isMaintenanceModeEnabled(env: WorkerEnv): boolean` (`[PROPOSED]`):**
   - Signature: `export function isMaintenanceModeEnabled(env: Pick<WorkerEnv, 'CLAREOS_MAINTENANCE_MODE'>): boolean`
   - Behavior: Evaluates `(env.CLAREOS_MAINTENANCE_MODE || '').trim().toLowerCase() === 'true'`. Defaults strictly to `false`.
2. **`src/worker/cloudflare-entry.ts` — Entrypoint Guards (`[PROPOSED]`):**
   - **`fetch(request, env, ctx)`:**
     - Preserves `ensureD1SchemaBootstrapped()` compatibility for `/api/health`.
     - If `isMaintenanceModeEnabled(env)` is true and `pathname !== '/api/health'`:
       - For `/api/*`, `/_proxy-gateway/*`, and `/.well-known/*`: immediately return `Response.json({ ok: false, error: 'ClareOS is temporarily in maintenance mode while database upgrades complete.', code: 'MAINTENANCE_MODE_ACTIVE', retryAfterSeconds: 60 }, { status: 503, headers: { 'Retry-After': '60', 'Cache-Control': 'no-store' } })`. Never runs session writes, OAuth callbacks, pending confirms, or token refreshes.
       - Static SPA assets served cleanly (or minimal `503` on API mutation paths) so operators can query `/api/health`.
   - **`scheduled(controller, env, ctx)` & `src/worker/index.ts:runScheduledSyncTasks(env)` (`[PROPOSED]`):**
     - Check `if (isMaintenanceModeEnabled(env))` first (inside both `cloudflare-entry.ts` and `runScheduledSyncTasks()` for defense-in-depth). Skip `cleanupExpiredAuthRecords`, OAuth token refreshes, incident polls, and domain checks immediately; log structured `{ event: 'scheduled.skipped_maintenance', cron: controller.cron }`.
   - **`queue(batch, env, ctx, controls)` & `src/worker/index.ts:handleQueueBatch()` (`[PROPOSED]`):**
     - Verified constraint (`src/runtime/queue-local.ts:293-331`): calling `controls.retry()` in `LocalQueue` increments `attempt` and moves messages to `dead_letter` after `maxDeliveryAttempts` (`3`), whereas `controls.defer({ delaySeconds })` reschedules **without** incrementing `attempt`!
     - Behavior under `isMaintenanceModeEnabled(env)`:
       - In `LocalQueue` (where `typeof controls?.defer === 'function'`): call `controls.defer({ delaySeconds: 60 })` on every message so `attempt` is NOT exhausted during multi-minute maintenance windows.
       - In Cloudflare Queues runtime (where `Message` provides `msg.retry({ delaySeconds: 60 })` without `defer`): call `msg.retry({ delaySeconds: 60 })` (and confirm queue `max_retries` in `wrangler.toml` exceeds maintenance window, or do not `ack()` so messages stay queued). **Never call `msg.ack()` during maintenance mode.**
3. **`src/worker/index.ts` — `GET /api/health` (`[EXISTING]` → `[PROPOSED]`):**
   - Add `maintenance: isMaintenanceModeEnabled(c.env)` to the existing `200` JSON response while preserving `ok: true`, `status: 'healthy'`, `database: 'ready'`, and `migrations: { required, applied, missingCount }`.
   - Satisfies `GA-09`: `scripts/deployment/health-check.ts:50` (`validateLiveHealthPayload`) continues passing `200` both after Step 2 (`38/38`) and Step 9 (`39/39`) while maintenance mode stays enabled!
4. **`server.ts` — Local Node Server Parity (`[EXISTING]` → `[PROPOSED]`):**
   - Enforce the identical `CLAREOS_MAINTENANCE_MODE === 'true'` short-circuit on `/api/*` (excluding `/api/health`) and `/_proxy-gateway/*`, and skip the local 15-minute `setInterval` background sweep when active.
5. **Pre-`0039` `T0` Build Isolation Rule (`GA-09` Mandatory Sequence):**
   - Implement, test, build, and archive the `T0` code on top of the **38-migration** `src/worker/d1-bootstrap.ts` (`REQUIRED_MIGRATIONS.length === 38`) into `${BASELINE_DIR}/t0-pre0039-source.tar.gz` **before `T1` appends `0039` to `REQUIRED_MIGRATIONS`**.
   - Reason (`d1-bootstrap.ts:3952-3972`): a `39`-migration Worker bundle throws `503 DATABASE_SCHEMA_NOT_READY` against a `38`-migration D1 database, so Step 2 (pre-migration `T0` rollout) must deploy the verified `38`-migration `T0` artifact.
6. **`scripts/reconcile-oauth-0039.ts` + `scripts/deployment/remote-d1-adapter.ts` + `scripts/deploy.ts` (`GA-07`, `GA-10`):**
   - `RemoteD1HttpAdapter` (`class RemoteD1HttpAdapter implements D1DatabaseLike`): wraps `POST https://api.cloudflare.com/client/v4/accounts/${accountId}/d1/database/${databaseId}/query` with parameterized `{ sql, params }`, `30_000ms` `AbortController`, and up to `3` jittered retries (`500, 1500, 3500ms`) strictly on `429/502/503/504`/network errors for reads & idempotent writes. Supports `batch(statements)` by executing sequentially and checking D1 results (noting Step 10 writes are idempotent via unique constraints + `WHERE NOT EXISTS` + cursor commit last).
   - `scripts/reconcile-oauth-0039.ts`: accepts `--env=staging|production`, `--resume`, `--dry-run`; acquires `acquireDeployLock()`, validates target UUID via `resolveAndVerifyLiveEnvironmentAsync()`, checks live Worker `/api/health` confirms `maintenance: true` (unless `--dry-run`), runs `runOAuthStep10Reconciliation(adapter, ...)`, runs `runOAuthStep11Assertions(adapter, { isRemote: true })` (including `GA-10` explicit SQL FK orphan queries), runs read-only `verifyAllEncryptedSecrets(adapter, ...)`, and writes non-secret JSON summary to `/tmp/clareos-reconcile-<env>-<ts>.json`.
   - `scripts/deploy.ts` & `scripts/deployment/migrations.ts`:
     - `--mode=migrate`: fail closed if live Worker `/api/health` does not report `maintenance: true` on non-empty existing DBs (overridable only for fresh `install` bootstrap).
     - `--mode=upgrade --skip-migrate` when `REQUIRED_MIGRATIONS.length >= 39`: `verify-d1-schema-post-migration` invokes `runOAuthStep11Assertions()` and hard-blocks Worker deploy if `oauth_reconciliation_runs` lacks a completed Step 10 run or any Step 11 invariant fails.

---

### 3.2 `T2` — Atomic Direct & Broker OAuth Confirmation + Scope Provenance + 6-Step Junction Lifecycle

1. **`src/integrations/cloudflare/oauth/scope-response.ts` — `normalizeDirectOAuthScopeStatus()` (`[PROPOSED]`):**
   - Signature:
     ```ts
     export function normalizeScopeStringArray(raw: unknown): string[];
     export function normalizeDirectOAuthScopeStatus(input: {
       rawStatus: string | null | undefined;
       rawProvenance: string | null | undefined;
       scopeConfirmedByProvider: number | boolean | null | undefined;
       grantedScopes: unknown;
       requestedScopes: unknown;
       missingScopes?: unknown;
       connectionStatus?: string | null;
     }): {
       scopeGrantStatus: DirectScopeGrantStatus;
       scopeResponseProvenance: ScopeResponseProvenance;
       scopeConfirmedByProvider: boolean;
       needsUserAttention: boolean;
       grantedScopes: string[];
       missingScopes: string[];
     }
     ```
   - Enforces all 10 cases from `B.0.4:651-698`:
     - Never rewrites `'full'`, `'partial'`, `'unknown_omitted'`, or `NULL` to `'provider_confirmed_full'` or `'omitted_inferred'` — maps all direct legacy statuses cleanly to `'unknown_unconfirmed'` (`provenance: 'unknown'`, `confirmed: false`, `needsUserAttention: true`).
     - Rejects `'provider_confirmed_full'` / `'provider_confirmed_partial'` / `'omitted_identical_inferred'` when `grantedScopes` array is empty or non-JSON or `connectionStatus !== 'connected'`, failing closed to `'unknown_unconfirmed'`.
     - Forces `'provider_confirmed_full'` with `missingScopes.length > 0` down to `'provider_confirmed_partial'` (`needsUserAttention: true`).
     - Leaves `'explicit_empty_unconfirmed'` and `'invalid_provider_scope'` unconfirmed (`needsUserAttention: true`).
2. **`src/worker/security.ts` — Audit & Quarantine Helpers (`[PROPOSED]`):**
   - `sanitizeAuditDetails(details: Record<string, unknown>): string` — applies `SENSITIVE_AUDIT_KEY_RE` (`:1502-1504`) + `redactSecrets()` for inline `INSERT INTO audit_logs` inside `DB.batch()` (verifying `{ pendingTable, pendingId, claimId, commitEventId }` pass unredacted).
   - `buildQuarantineEvidenceJson(input: QuarantineEvidenceAllowlistInput): string` — constructs strict 8-key allowlisted JSON (`{ flow, reason, stage, accountsJsonType, rawLength, malformedCount, missingAccountIdCount, missingNameCount }`) per `B.0.4:755-765`. Zero raw tokens, ciphertexts, IVs, or account arrays.
3. **`src/worker/services/oauth-pending-claims.ts` — Core Service (`[PROPOSED]`):**
   - **`pendingAccountsPayloadSchema`** (`B.0.4:845-871`): strict Zod array (`z.array(z.object({ id: z.string().trim().min(1), name: z.string().trim().min(1), type: z.string().trim().min(1).optional() })).min(1)`), replacing fail-open `parsePendingAccountsPayload` (`accounts.ts:818-847`) and `parseArr` (`broker.ts:1630-1657`).
   - **`acquirePendingClaimLease(db, params)`:** Single SQLite CAS `UPDATE ${table} SET claim_id = ?, claimed_at = ?, claim_expires_at = ?, claim_attempts = claim_attempts + 1 WHERE id = ? AND organization_id = ? AND user_id = ? AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > ? AND (claim_id IS NULL OR claim_expires_at <= ?) RETURNING *`. Returns `'ACQUIRED' | 'BUSY_ACTIVE_CLAIM' | 'CONSUMED' | 'QUARANTINED' | 'EXPIRED' | 'NOT_FOUND'`.
     - TTL = **`30_000ms`** (`30s`).
   - **`extendPendingClaimLease(db, params)`:** Synchronous renewal called **before** `DB.batch()` when `< 8_000ms` remains on the `30s` claim (`WHERE id = ? AND claim_id = ? AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > ?`). On `changes === 0`, throws `OAuthConfirmLeaseLostError` (`409 OAUTH_CONFIRM_LEASE_LOST`).
   - **`releasePendingClaimLease(db, params)`:** Called inside `catch` on recoverable `409` errors (`CLOUDFLARE_ACCOUNT_MISMATCH`, `OAUTH_DOWNGRADE_BLOCKED`, or failed batch exception if lease still held): `UPDATE ${table} SET claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL WHERE id = ? AND claim_id = ? AND consumed_at IS NULL AND quarantined_at IS NULL`.
   - **`buildPendingQuarantineBatch(db, params)`** (`B.0.8` §5 `B08-02` unified builder):
     - Supports two strictly disjoint modes:
       - **Pre-claim (`mode: 'pre_claim'`)**: `reason = 'PENDING_PAYLOAD_INVALID'`. `WHERE id = ? AND organization_id = ? AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > ? AND (claim_id IS NULL OR claim_expires_at <= ?)`.
       - **Post-claim (`mode: 'post_claim'`)**: `reason IN ('PENDING_POST_CLAIM_PAYLOAD_INVALID', 'PENDING_DECRYPT_FAILED')`. `WHERE id = ? AND organization_id = ? AND consumed_at IS NULL AND quarantined_at IS NULL AND expires_at > ? AND claim_id = ? AND claim_expires_at > ?`.
     - Both modes atomically scrub `claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL, consumed_at = :qNowIso, quarantined_at = :qNowIso, quarantine_reason = :reason, encrypted_access_token = '[QUARANTINED]', access_token_iv = '', encrypted_refresh_token = NULL, refresh_token_iv = NULL, accounts_json = '[]'` (`'unknown_unconfirmed'` direct vs `'unknown_omitted'` broker), insert deduped secret-free `oauth_reconciliation_issues` (`ON CONFLICT DO NOTHING` against `idx_oauth_recon_issues_dedup`), write failure `audit_logs` (`status = 'failure'`), and finish with `INSERT INTO oauth_confirm_commit_verifier(..., expected_mode = 'quarantine', commit_now_iso = :qNowIso)`.
   - **`buildDirectConfirmBatch(db, params)`** (`B.0.6` §4.2 + `B.0.7` + `B.0.8` §4):
     - Fresh `commitNowIso = new Date().toISOString()`, `auditLogId = generateUuid()`, `commitEventId = generateUuid()`.
     - Exact `<directClaimFence>`: `EXISTS (SELECT 1 FROM cloudflare_oauth_pending p WHERE p.id = :pendingId AND p.organization_id = :orgId AND p.user_id = :actorUserId AND p.claim_id = :claimId AND p.claim_expires_at > :commitNowIso AND p.expires_at > :commitNowIso AND p.consumed_at IS NULL AND p.quarantined_at IS NULL)`.
     - Statements in exact deterministic order:
       1. `stmt_0`: Upsert/insert `cloudflare_oauth_connections` setting `last_oauth_claim_id = :claimId`, full provenance fields, tokens, scopes, fenced by `<directClaimFence>`.
       2. `stmt_1..M`: `INSERT ... ON CONFLICT DO UPDATE` (with `oauth_connection_id = NULL` on initial `INSERT` — **never** direct pointer write so Trigger `9.4` succeeds!) or `UPDATE cloudflare_accounts` (`last_oauth_claim_id = :claimId`, `scope_response_provenance`, `scope_confirmed_by_provider`, `needs_user_attention`, omitting `oauth_connection_id`), fenced by `<directClaimFence>`.
       3. `stmt_{M+1..2M}`: Demote any prior `is_primary_for_account = 1` rows in `cloudflare_oauth_connection_accounts` (`is_primary_for_account = 0, link_status = 'superseded', last_oauth_claim_id = :claimId, updated_at = :commitNowIso`), fenced by `<directClaimFence>`.
       4. `stmt_{2M+1..3M}`: Upsert target rows in `cloudflare_oauth_connection_accounts` (`is_primary_for_account = 0, link_status = 'active', last_oauth_claim_id = :claimId`), fenced by `<directClaimFence>`.
       5. `stmt_{3M+1}`: Single batch `UPDATE cloudflare_oauth_connection_accounts SET is_primary_for_account = 1, last_oauth_claim_id = :claimId, updated_at = :commitNowIso WHERE connection_id = :connId AND organization_id = :orgId AND cloudflare_account_id IN (...) AND link_status = 'active' AND <directClaimFence>` → **Trigger `9.3` sets `cloudflare_accounts.oauth_connection_id = :connId` automatically**.
       6. `stmt_{k-1}`: Atomic `INSERT INTO audit_logs` (`id = :auditLogId`, `organization_id`, `actor_user_id`, `action = 'account.connect_oauth_confirm'`, `status = 'success'`, `details_json = sanitizeAuditDetails({ pendingTable: 'cloudflare_oauth_pending', pendingId, claimId, commitEventId })`, `created_at = :commitNowIso`) fenced by `<directClaimFence>`.
       7. `stmt_k` (**LAST data statement**): `UPDATE cloudflare_oauth_pending SET consumed_at = :commitNowIso, claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL, encrypted_access_token = '[CONSUMED]', access_token_iv = '', encrypted_refresh_token = NULL, refresh_token_iv = NULL, accounts_json = '[]', commit_manifest_json = :manifestJson WHERE id = :pendingId AND organization_id = :orgId AND user_id = :actorUserId AND claim_id = :claimId AND claim_expires_at > :commitNowIso AND expires_at > :commitNowIso AND consumed_at IS NULL AND quarantined_at IS NULL`.
       8. `stmt_{k+1}` (**Trailing Verifier**): `INSERT INTO oauth_confirm_commit_verifier (pending_table, pending_id, organization_id, claim_id, audit_log_id, expected_mode, commit_now_iso) VALUES ('cloudflare_oauth_pending', :pendingId, :orgId, :claimId, :auditLogId, 'consume', :commitNowIso)`.
   - **`buildBrokerConfirmBatch(db, params)`** (`B.0.6` §4.3 + `B.0.8` §4):
     - Symmetric builder with `<brokerClaimFence + activeBrokerFence>` (`broker_installations.status = 'verified' AND revoked_at IS NULL AND deactivated_by IS NULL AND rotation_state != 'recovery_required'` when `instSource === 'database'`).
     - Any direct->broker account conversion runs `UPDATE cloudflare_oauth_connection_accounts SET is_primary_for_account = 0, link_status = 'superseded', last_oauth_claim_id = :claimId, updated_at = :commitNowIso WHERE cloudflare_account_id = :acctId AND is_primary_for_account = 1` **before** updating `cloudflare_accounts` (`connection_origin = 'broker', broker_installation_id = :instId`, Trigger `9.3` clears `oauth_connection_id = NULL`).
     - `stmt_{k-1}`: `action = 'account.broker_oauth_confirm'`, `details_json` `{ pendingTable: 'broker_oauth_pending', pendingId, claimId, commitEventId }`.
     - `stmt_k`: terminal `[CONSUMED]` scrub (`iv = ''`, `commit_manifest_json`).
     - `stmt_{k+1}`: `oauth_confirm_commit_verifier` (`pending_table = 'broker_oauth_pending'`, `expected_mode = 'consume'`).
4. **Caller Refactors (`accounts.ts`, `broker.ts`, `cloudflare-integrations.ts`, `broker-installation.ts`):**
   - `src/worker/routes/accounts.ts`:
     - `:238, :251` OAuth init: write `oauth_states.target_account_id` (`flow_source = 'accounts'`), never `target_connection_id`.
     - `:2075-2142` `GET /api/accounts/oauth/pending/:token`: check expiry -> `404`; check `quarantined_at` -> `409 PENDING_OAUTH_QUARANTINED`; validate via `pendingAccountsPayloadSchema` (`buildPendingQuarantineBatch('pre_claim')` if invalid -> `409` on active claim else `422 PENDING_OAUTH_PAYLOAD_INVALID`); never default missing `scopeMetadata` to `'provider_confirmed_full'`.
     - `:2144-2456` `POST /api/accounts/oauth/confirm`: `acquirePendingClaimLease()` -> `releasePendingClaimLease()` on recoverable `409` -> strict post-claim Zod / decrypt (running `buildPendingQuarantineBatch('post_claim')` on invalid payload `'PENDING_POST_CLAIM_PAYLOAD_INVALID'` or decrypt failure `'PENDING_DECRYPT_FAILED'` -> `422`) -> bounded `6s` probes -> `<8s` `extendPendingClaimLease()` -> `buildDirectConfirmBatch()` (remove post-batch `recordAuditLog()` at `:2423`) -> inspect `consumeChanges === 0` (meaning `RAISE(IGNORE)` exited on expired/stolen lease -> `409 OAUTH_CONFIRM_LEASE_LOST`).
     - `:455, :612, :2625, :3338` (API token connect, bulk import, PATCH): demote `is_primary_for_account = 0, link_status = 'superseded'` on `cloudflare_oauth_connection_accounts` instead of writing `cloudflare_accounts.oauth_connection_id = NULL` directly (which Trigger `9.4` aborts!).
     - `:818-1205` (`quick-connect`): use 6-step junction lifecycle (`OAuth INSERT` with `oauth_connection_id = NULL`, upsert/demote/promote junction) + `refreshOAuthTokenWithLease()`.
     - `:3689-3707` (`DELETE /api/accounts/:id`): check if sibling active `cloudflare_oauth_connection_accounts` exist for the underlying `oauth_connection_id` before calling upstream `cf.revokeOAuthToken()`; demote only the deleted account's junction link unless it is the last active link.
     - New Admin Endpoints (`B.0.4` §7 #5–6): `GET /api/accounts/:id/connections` (`requirePermission('accounts.write')` / admin-role) returning linked sibling connections + health/provenance; `POST /api/accounts/:id/select-connection` atomically demoting old primary link & promoting target `'active'` link in `cloudflare_oauth_connection_accounts` (Trigger `9.3` flips `cloudflare_accounts.oauth_connection_id`).
   - `src/worker/routes/broker.ts`:
     - `:307, :1343`: preserve broker isolation (`connection_origin = 'broker'`, `oauth_connection_id = NULL` via junction demote if switching from direct).
     - `:1630-1877`: convert `GET /api/broker/oauth/pending/:token` and `POST /api/broker/oauth/confirm` to `acquirePendingClaimLease()`, strict `pendingAccountsPayloadSchema`, `buildPendingQuarantineBatch` (`'unknown_omitted'`), `buildBrokerConfirmBatch()` (remove `:1775` pre-burn & `:1862` post-batch `recordAuditLog()`).
   - `src/worker/routes/cloudflare-integrations.ts`:
     - `:346-368`: delegate `normalizeScopeGrantStatusForCompare()` to `normalizeDirectOAuthScopeStatus()`.
     - `:1676-1687`: remove implicit same-`subject_id` connection overwrite; create new connection unless explicit `targetConnectionId` was authorized in `oauth_states` (`mode = 'reconnect'|'upgrade_scopes'`).
     - `:1881, :1918, :2159, :2210`: convert account upserts/updates to 6-step junction lifecycle.
     - `:2548-2885` (`POST /api/integrations/cloudflare/refresh`): delegate entirely to Branch 1 `refreshOAuthTokenWithLease(env, { branch: 'direct_connection', connectionId: conn.id })` instead of calling raw `cf.refreshOAuthToken()` unlocked.
     - `:2909-3127` (`/disconnect` & `/revoke`): update `cloudflare_oauth_connection_accounts` (`is_primary_for_account = 0, link_status = 'disconnected'|'revoked'`) inside the same `DB.batch()` so Trigger `9.3` clears `cloudflare_accounts.oauth_connection_id = NULL` atomically.
   - `src/worker/services/broker-installation.ts:1012-1052`:
     - On broker installation revocation/deactivation, also clear `claim_id = NULL, claimed_at = NULL, claim_expires_at = NULL, access_token_iv = '', encrypted_refresh_token = NULL, refresh_token_iv = NULL` across `broker_oauth_states` & `broker_oauth_pending` alongside `[REVOKED]`.

---

### 3.3 `T3` — D1 Distributed OAuth Refresh Leases & Bounded HTTP Timeouts

1. **`src/worker/cloudflare-api.ts` (`[EXISTING]` → `[PROPOSED]`):**
   - Add `private async fetchWithTimeout(url: string, init: RequestInit, timeoutMs: number): Promise<Response>` with `AbortController`, `setTimeout(..., timeoutMs)`, `clearTimeout` in `finally`, and `res.body?.cancel().catch(() => {})` on error/timeout.
   - Apply exact per-operation deadlines with **0 auto-retries**:
     - `exchangeOAuthCode()` (`:485`): `12_000ms`
     - `refreshOAuthToken()` (`:537`): `12_000ms`
     - `getOAuthUserInfo()` (`:581`): `5_000ms`
     - `revokeOAuthToken()` (`:592`): `8_000ms`
     - Optional post-confirm/verify probes (`listAccounts` / `verifyTokenAndAccount` when passed `{ timeoutMs: 6_000, maxRateLimitRetries: 0 }`): `6_000ms`.
2. **`src/worker/services/broker-installation.ts` (`[EXISTING]` → `[PROPOSED]`):**
   - Expose `createBrokerClient(env, { timeoutMs: 12_000 })` (`ClareOsBrokerClient` at `src/integrations/clareos-auth/broker-client.ts:470-535` already implements `AbortController`, bounded `timeoutMs`, and `0` auto-retries).
3. **`src/worker/services/credentials.ts` — `refreshOAuthTokenWithLease()` (`[PROPOSED]`):**
   - Delete isolate-only `inFlightTokenRefreshes` Map (`:70`) and rewrite `performOAuthTokenRefresh` (`:118-533`) into an explicit **3-branch** CAS lease state machine (`B.0.4` §§3.1–3.4):
     - **Branch 1 (`direct_connection` — `cloudflare_oauth_connections`):**
       - Acquire lease (`45_000ms` TTL): `UPDATE cloudflare_oauth_connections SET refresh_lock_id = ?, refresh_lock_until = ?, updated_at = ? WHERE id = ? AND organization_id = ? AND status NOT IN ('revoked','disconnected') AND (refresh_lock_until IS NULL OR refresh_lock_until <= ?) RETURNING *`.
       - Sync `cloudflare_oauth_connections`, active `cloudflare_oauth_connection_accounts`, and `cloudflare_accounts` (`WHERE oauth_connection_id = :connId` only — respecting pointer ownership).
     - **Branch 2 (`legacy_unlinked_account` — unlinked direct `cloudflare_accounts`):**
       - Acquire lease on `cloudflare_accounts`: `WHERE id = ? AND organization_id = ? AND auth_type = 'oauth' AND COALESCE(connection_origin,'direct') != 'broker' AND oauth_connection_id IS NULL AND NOT EXISTS (SELECT 1 FROM cloudflare_oauth_connection_accounts j WHERE j.cloudflare_account_id = cloudflare_accounts.id AND j.is_primary_for_account = 1) AND (refresh_lock_until IS NULL OR refresh_lock_until <= ?)`.
       - Commit `UPDATE cloudflare_accounts` guarded by **both** `refresh_lock_id = :lockId` and `oauth_connection_id IS NULL` (`TC-LCK-04`: if Step 10 or concurrent confirm promotes this account into a junction connection mid-flight, commit yields `0` changes and fails cleanly `409 OAUTH_REFRESH_LEASE_LOST`).
     - **Branch 3 (`broker_account` — `cloudflare_accounts` with `connection_origin = 'broker'`):**
       - Re-verify `broker_installations` is active/verified (`<activeBrokerFence>`), acquire lease on `cloudflare_accounts` (`WHERE ... connection_origin = 'broker' AND (refresh_lock_until IS NULL OR refresh_lock_until <= ?)`), call `brokerClient.refreshCloudflareToken(...)` (`12_000ms` timeout), and commit guarded by `refresh_lock_id = :lockId AND connection_origin = 'broker'`.
   - **Lease Contention Backoff (Waiters):**
     - If initial CAS loses to active holder: re-read target row across deterministic backoff steps `[120, 220, 350, 500, 750, 1000]ms + random(0..75)ms` (capped at `10_000ms` total elapsed wait). If refreshed token becomes fresh (`expiresAt > now + threshold`), return freshly stored token; if holder finishes/fails or `10s` expires with lock still held, throw `409 OAUTH_REFRESH_IN_PROGRESS`.
   - **Synchronous Checkpoints (Zero Background Timers):**
     - **Checkpoint A** (before calling upstream OAuth/broker API) and **Checkpoint B** (after upstream response returns, before D1 commit `UPDATE`): if `(lockUntilMs - Date.now()) < 15_000`, synchronously run `UPDATE ... SET refresh_lock_until = :newLockUntil WHERE id = :targetId AND refresh_lock_id = :lockId AND refresh_lock_until > :nowIso`. If `changes === 0`, abort immediately with `409 OAUTH_REFRESH_LEASE_LOST` (`0` token writes).
   - **Failure Matrix (Ciphertexts Preserved on All Ambiguous/Auth Errors):**
     - **Class A (`400 / 401 / 403` invalid_grant/revoked):** Mark `status = 'expired'`, preserve existing `encrypted_access_token` / `encrypted_refresh_token`, return `401` (`reauthRequired: true`).
     - **Class B (`AbortError` timeout, `429`, `5xx`, network error):** Mark `status = 'error'`, preserve ciphertexts, `0` auto-retries, return `502`/`504`.
     - **Class C (direct `scopeResolution.failClosed`):** Clear active granted scopes & mark `needs_user_attention = 1` (`422 INVALID_REFRESH_SCOPE`), preserve ciphertexts.
   - **`finally` Cleanup:** `UPDATE ... SET refresh_lock_id = NULL, refresh_lock_until = NULL WHERE id = ? AND refresh_lock_id = ?`.
   - **Permanent No-2PC Boundary (`B.0.4:116`):** Documented explicitly: if Cloudflare rotates a single-use refresh token and our HTTP client hits the `12s` timeout or Worker dies before D1 commit, D1 retains prior tokens with `'error'`, and the subsequent refresh safely lands in Class A (`'expired'`) triggering user reauthorization.

---

### 3.4 `T4` — Encryption Inventory, Rotation Integrity & Bounded Auth Cleanup

1. **`src/worker/services/encryption-inventory.ts` (`[PROPOSED]`):**
   - Single exported registry `ENCRYPTED_D1_INVENTORY: readonly EncryptedTableInventorySpec[]` covering **all 17 D1 tables / 28 ciphertext-IV pairs** (`B.0.5` §7.1) and `TRANSIENT_ENCRYPTED_KV_PREFIXES` (`2` KV prefixes, `B.0.5` §7.2):

   | # | D1 Table (`17` Total) | PK Column | Metadata (`key_version` / `updated_at`) | Ciphertext/IV Pairs (`28` Total) | Special Policy / Sentinel Rule |
   | :-: | :--- | :--- | :--- | :--- | :--- |
   | 1 | `users` | `id` | No `key_version`, No `updated_at` | `mfa_secret_encrypted`/`mfa_secret_iv` (nullable) | Nullable |
   | 2 | `cloudflare_accounts` | `id` | `key_version`, `updated_at` | `encrypted_token`/`token_iv`; `encrypted_access_token`/`access_token_iv`; `encrypted_refresh_token`/`refresh_token_iv` | Sentinels `[OAUTH_MANAGED]` (disconnected/`token_iv=''`), `[REVOKED]`, `[DISCONNECTED]` |
   | 3 | `oauth_states` | `id` | `key_version`, No `updated_at` | `encrypted_pkce_verifier`/`pkce_verifier_iv` | Terminal `[CONSUMED]`, `[QUARANTINED]` (`iv = ''`) |
   | 4 | `worker_bindings` | `id` | `key_version`, `updated_at` | `encrypted_value`/`value_iv` | Required active secret |
   | 5 | `worker_proxy_mappings` | `id` | `key_version`, `updated_at` | `encrypted_config`/`config_iv`; `encrypted_upstream_secret`/`upstream_secret_iv` (nullable) | Second pair nullable |
   | 6 | `project_git_triggers` | `id` | `key_version`, `updated_at` | `encrypted_webhook_secret`/`webhook_secret_iv`; `encrypted_github_token`/`github_token_iv` (nullable) | Dual-pair **single-row atomic `UPDATE`** so shared `key_version` never skews (`TC-ENC-14`) |
   | 7 | `alert_webhooks` | `id` | `key_version`, `updated_at` | `encrypted_secret`/`secret_iv` | Nullable optional secret |
   | 8 | `user_oauth_states` | `id` | No `key_version`, No `updated_at` | `encrypted_pkce_verifier`/`pkce_verifier_iv` | Terminal `[CONSUMED]`/`[EXPIRED]` (`iv = ''`) |
   | 9 | `cloudflare_oauth_pending` | `id` | `key_version`, No `updated_at` | `encrypted_access_token`/`access_token_iv`; `encrypted_refresh_token`/`refresh_token_iv` (nullable) | Skip rotation & defer retirement when `claim_id IS NOT NULL AND claim_expires_at > nowIso` (`TC-ENC-10`); terminal `[CONSUMED]`/`[QUARANTINED]`/`[REVOKED]` (`iv = ''`) |
   | 10 | `broker_installations` | `id` | `key_version`, `updated_at` | `encrypted_installation_secret`/`installation_secret_iv`; `encrypted_previous_secret`/`previous_secret_iv`; `encrypted_pending_secret`/`pending_secret_iv`; `encrypted_pending_hmac_key`/`pending_hmac_key_iv` | Required installation secret accepts `[REVOKED]` sentinel (`iv = '[REVOKED]'` or legacy non-empty `iv` normalized cleanly; `TC-ENC-04` / `B.0.5:365-367`) when revoked |
   | 11 | `broker_oauth_states` | `id` | `key_version`, No `updated_at` | `encrypted_pkce_verifier`/`pkce_verifier_iv`; `encrypted_nonce`/`nonce_iv` | Terminal `[CONSUMED]`/`[REVOKED]` |
   | 12 | `broker_oauth_pending` | `id` | `key_version`, No `updated_at` | `encrypted_access_token`/`access_token_iv`; `encrypted_refresh_token`/`refresh_token_iv` (nullable) | Live `CLAIMED` deferral + `[CONSUMED]`/`[QUARANTINED]`/`[REVOKED]` (`iv = ''`) |
   | 13 | `cloudflare_oauth_connections` | `id` | `key_version`, `updated_at` | `encrypted_access_token`/`access_token_iv`; `encrypted_refresh_token`/`refresh_token_iv` (nullable) | Required when `status IN ('connected','expired','error')`; sentinel `'revoked'`/`'disconnected'` |
   | 14 | `cloudflare_turnstile_configs` | **`organization_id`** | `key_version`, `updated_at` | `encrypted_secret_key`/`secret_key_iv` | Primary key is `organization_id` (no `id` col, `TC-ENC-12`) |
   | 15 | `ai_provider_credentials` | `id` | `key_version`, `updated_at` | `encrypted_api_key`/`api_key_iv` | Required active secret |
   | 16 | `project_build_runners` | `id` | `key_version`, `updated_at` | `encrypted_auth_token`/`auth_token_iv` | Nullable (`auth_mode = 'none'`) |
   | 17 | `application_installation_secrets` | `id` | `key_version`, `updated_at` | `encrypted_value`/`value_iv` | `UPDATE` **only** `encrypted_value, value_iv, key_version, updated_at` to satisfy `0037:219-232` `trg_app_install_secrets_validate_update` (`TC-ENC-13`) |

   - **2 Transient KV Prefixes (Excluded from D1 Counts):** `mfa_pending:${userId}` (`600s` TTL, `src/worker/routes/auth.ts:1661-1667`) and `oauth_exchange:${sha256Hex}` (`120s` TTL, `src/worker/routes/auth.ts:3261-3267`).
2. **`src/worker/services/encryption-rotation.ts` (`[EXISTING]` → `[PROPOSED]`):**
   - Replace fail-open `listRowsSafe()` (`:118-128`) with fail-closed `listRowsStrict()` (record `{ table, error }` into `tableErrors` and mark every pair of that table `'not_inspected'`).
   - Implement exact **7** `PairVerificationClassification` states (`B.0.7` §7.1):
     - **4 Qualifying (`countsAsVerified = true`):** `'verified_decrypted'`, `'verified_absent_nullable'`, `'verified_empty_table'`, `'verified_terminal_sentinel'`.
     - **3 Blocking (`countsAsVerified = false`):** `'deferred_active_claim'`, `'failed'`, `'not_inspected'`.
   - Enforce per-pair completeness equation (`B.0.6` §8.1):
     `decryptedRows + absentNullableRows + validSentinelRows + deferredActiveClaimRows + failedRows === tableRowCount`.
   - Normalize stale non-empty IVs on valid terminal `[CONSUMED]`/`[QUARANTINED]`/`[REVOKED]` rows (except `broker_installations.installation_secret_iv = '[REVOKED]'`) to `''` during rotation.
   - Harden **`retireLegacyD1AutoKey(env)`** (`:544-598`): runs `verifyAllEncryptedSecrets()` with **`ENCRYPTION_KEY_PREVIOUS: undefined`** (primary key only) and throws / keeps `_wm_system_secrets` + KV `system:auto_encryption_key` intact unless:
     `report.ok === true && report.verifiedTables.length === 17 && report.verifiedPairs === 28 && report.deferredActiveClaims === 0 && report.failedRecords.length === 0 && report.tableErrors.length === 0`.
3. **`src/worker/services/auth-cleanup.ts` (`[EXISTING]` → `[PROPOSED]`):**
   - Add bounded (`ORDER BY expires_at ASC LIMIT 500`, max `10` loop iterations per run) sweeps for:
     - `cloudflare_oauth_pending` (`T2` pending cleanup)
     - `broker_oauth_states` (`expired`/`consumed` cleanup)
     - `broker_oauth_pending` (`expired`/`consumed`/`quarantined` cleanup)
   - Exact rules (`TC-B-08`, `TC-B-09`, `TC-CLN-01`):
     - Delete `EXPIRED` (`expires_at <= nowIso`, **including** rows with orphan crash `claim_id` once `expires_at <= nowIso`).
     - **Skip** any active `CLAIMED` row (`claim_id IS NOT NULL AND claim_expires_at > nowIso AND expires_at > nowIso`).
     - Delete `CONSUMED` (`consumed_at IS NOT NULL AND quarantined_at IS NULL AND consumed_at <= cutoff24hIso`).
     - Retain `QUARANTINED` for `7` days; purge only when `quarantined_at <= cutoff7dIso`.
     - **Never** delete from `oauth_reconciliation_issues` during automatic cleanup.

---

## 4. Migration `0039` Component Specification (`T1`)

### 4.1 Filename, Safety Rules & Bootstrap Synchronization
- **Target File (`[PROPOSED]`):** `migrations/0039_oauth_connection_lifecycle_hardening.sql` (append `'0039_oauth_connection_lifecycle_hardening.sql'` as #39 in `REQUIRED_MIGRATIONS` in `src/worker/d1-bootstrap.ts` *after* freezing the pre-`0039` `T0` artifact).
- **`inspectMigrationSqlSafety()` Compliance (`scripts/migrate-d1.ts:12-87`):**
  - Zero `PRAGMA foreign_keys = OFF`.
  - Zero `TRUNCATE TABLE`, zero `ALTER TABLE ... DROP COLUMN`.
  - Zero `IF NOT EXISTS` on staging/rebuild tables (`_mig0039_*`, `oauth_states_new`, `cloudflare_oauth_pending_new`).
  - Zero `INSERT OR IGNORE INTO *_new` (use plain deterministic `INSERT INTO ... SELECT ...`).
  - Zero standalone `DROP TABLE` without matching `_new` swap or explicit `_mig0039_*` ephemeral cleanup in Step 5.
- **`d1-bootstrap.ts` `performBootstrap()` Parity (`:3935-4534`):** Mirror all additive `0039` tables, columns, partial indexes, and `CREATE TRIGGER IF NOT EXISTS` statements idempotently so fresh `LocalD1Database` bootstraps match applied migrations `0001`–`0039` 1:1.

### 4.2 Ordered Migration Steps (`Steps 1–9` in SQL + `Steps 10–11` in TS/CLI)

| Step | Component & Exact Objects | Key Invariants, Column Additions & SQL Constraints (`[PROPOSED]`) |
| :-: | :--- | :--- |
| **Step 1** | **Staging & Reconciliation Tables** (`B.0.2:163-205`) | Create `_mig0039_expected_counts (table_name TEXT PRIMARY KEY, expected_count INTEGER NOT NULL)` and `_mig0039_assertions (check_name TEXT PRIMARY KEY, ok INTEGER NOT NULL CHECK (ok = 1))`. Create `oauth_reconciliation_runs` (`id, run_type, status, last_processed_connection_id, total_connections_scanned, secondary_links_inserted, issues_recorded, started_at, completed_at, error_message`) & `oauth_reconciliation_issues` (`id, run_id, organization_id, source_table, source_id, issue_code, resolution_status, raw_evidence_json, created_at, resolved_at`) + `idx_oauth_recon_issues_org_status` + dedup partial unique index `idx_oauth_recon_issues_dedup(source_table, source_id, issue_code) WHERE resolution_status = 'open'`. |
| **Step 2** | **Parent Composite Unique Indexes** (`B.0.4:941`) | Create `idx_cf_accounts_org_id ON cloudflare_accounts(organization_id, id)` and `idx_cf_oauth_conn_org_id ON cloudflare_oauth_connections(organization_id, id)` so child composite foreign keys `(organization_id, target_*)` are valid in SQLite/D1. |
| **Step 3** | **Rebuild `oauth_states` → `oauth_states_new`** (`B.0.2:220-260`, `B.0.4:941`) | Add `target_account_id TEXT`, `flow_source TEXT NOT NULL CHECK (flow_source IN ('accounts', 'integrations'))`; composite FKs `(organization_id, target_connection_id) REFERENCES cloudflare_oauth_connections(organization_id, id) ON DELETE NO ACTION` & `(organization_id, target_account_id) REFERENCES cloudflare_accounts(organization_id, id) ON DELETE NO ACTION`; flow-source `CHECK` (splitting `accounts` vs `integrations` targets). Clean/copy all rows deterministically (moving any legacy `accounts`-flow `target_connection_id` pointing at a `cloudflare_accounts.id` into `target_account_id`, scrubbing unconsumed cross-org/dangling targets to `[QUARANTINED]` + logging secret-free `oauth_reconciliation_issues`), assert row-count parity via `_mig0039_assertions`, `DROP TABLE oauth_states`, `ALTER TABLE oauth_states_new RENAME TO oauth_states`, recreate `idx_oauth_states_hash`, `idx_oauth_states_expires`, `idx_oauth_states_target_conn`, `idx_oauth_states_target_acct`. |
| **Step 4** | **Rebuild `cloudflare_oauth_pending` → `cloudflare_oauth_pending_new`** (`B.0.4:747-765`, `B.0.5:133-144`, `B.0.6:90-92`) | Preserve all existing columns and add **17** columns (`target_account_id`, `target_connection_id`, **8** scope provenance cols [`requested_scopes_json`, `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0`, `needs_user_attention INTEGER NOT NULL DEFAULT 1`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`], and **7** claim/quarantine/manifest cols [`claim_id`, `claimed_at`, `claim_expires_at`, `claim_attempts INTEGER NOT NULL DEFAULT 0`, `quarantined_at`, `quarantine_reason`, `commit_manifest_json`]). Enforce composite FKs `(organization_id, target_connection_id)` & `(organization_id, target_account_id)` `ON DELETE NO ACTION` and **3** `CHECK`s: claim tuple all-NULL/all-set with `consumed_at IS NULL AND quarantined_at IS NULL`; terminal quarantine integrity (`quarantined_at`, `quarantine_reason`, `consumed_at`, `claim_id=NULL`, `encrypted_access_token='[QUARANTINED]'`, `access_token_iv=''`, refresh NULL); terminal `[CONSUMED]`/`[REVOKED]` (`claim_*` NULL, `access_token_iv=''`, refresh NULL). Historical copy detects malformed `accounts_json` / non-object entries / missing `id|name` on unexpired unconsumed rows and quarantines them with secret-free `raw_evidence_json` (`oauth_reconciliation_issues`), sets Track B `'unknown_unconfirmed'`/`'unknown'`/`0`/`1` defaults when `scopeMetadata` is missing, and normalizes pre-0039 `[CONSUMED]` IVs to `''`. Assert exact row parity, drop, rename, recreate `idx_cf_oauth_pending_org`, `idx_cf_oauth_pending_cleanup`, `idx_cf_oauth_pending_quarantined`, `idx_cf_oauth_pending_target_acct`, `idx_cf_oauth_pending_target_conn`, `idx_cf_oauth_pending_claim`. |
| **Step 5** | **Drop Staging Tables** | `DROP TABLE _mig0039_assertions; DROP TABLE _mig0039_expected_counts;` (`inspectMigrationSqlSafety()` compliant). |
| **Step 6** | **Additive `ALTER TABLE`s (**29** Columns Total), Junction & Verifier Tables, Audit Claim Index** | • **`cloudflare_oauth_connections` (+14 cols):** `refresh_lock_id`, `refresh_lock_until`, `scope_grant_status`, `scope_response_provenance`, `scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0`, `needs_user_attention INTEGER NOT NULL DEFAULT 1`, `missing_scopes_json`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `granted_features_json`, `scope_discrepancy_summary_json`, `connection_label`, `last_oauth_claim_id`.<br>• **`cloudflare_accounts` (+8 cols):** `scope_response_provenance`, `scope_confirmed_by_provider INTEGER NOT NULL DEFAULT 0`, `needs_user_attention INTEGER NOT NULL DEFAULT 1`, `extra_scopes_json`, `rejected_scopes_json`, `lost_scopes_json`, `scope_discrepancy_summary_json`, `last_oauth_claim_id` *(retains `authorized_features_json`)*.<br>• **`broker_oauth_pending` (+7 cols sequential `ALTER TABLE`):** `quarantined_at`, `quarantine_reason`, `claim_id`, `claimed_at`, `claim_expires_at`, `claim_attempts INTEGER NOT NULL DEFAULT 0`, `commit_manifest_json` + claim/quarantine `CHECK`s using **`scope_grant_status = 'unknown_omitted'`** (`0014:77` `CHECK` compliant).<br>• **New Junction `cloudflare_oauth_connection_accounts`:** composite FKs `(organization_id, connection_id)` & `(organization_id, cloudflare_account_id)`, `is_primary_for_account INTEGER NOT NULL CHECK (is_primary_for_account IN (0, 1))`, `link_status TEXT NOT NULL CHECK (link_status IN ('active','error','expired','disconnected','revoked','superseded'))`, `CHECK (NOT (is_primary_for_account = 1 AND link_status IN ('disconnected','revoked','superseded')))`, `last_oauth_claim_id`, provenance/discrepancy cols, `authorized_features_json`, `workers_read_verified`, `UNIQUE(connection_id, cloudflare_account_id)`, partial unique `idx_cf_oauth_conn_accts_primary_acct(cloudflare_account_id) WHERE is_primary_for_account = 1`.<br>• **New Zero-Row Verifier `oauth_confirm_commit_verifier` (`B.0.7:208-216`):** `pending_table CHECK IN ('cloudflare_oauth_pending','broker_oauth_pending')`, `pending_id`, `organization_id`, `claim_id` (nullable for pre-claim), `audit_log_id`, `expected_mode CHECK IN ('consume','quarantine')`, `commit_now_iso`.<br>• **Audit Index (`B.0.8:144-146`):** `idx_audit_logs_oauth_confirm_claim` (`audit_logs` columns completely unchanged!).<br>• **Remaining Indexes:** `idx_cf_oauth_conn_refresh_lock`, `idx_cf_accounts_refresh_lock`, `idx_broker_oauth_pending_cleanup`, `idx_broker_oauth_pending_quarantined`, `idx_broker_oauth_pending_claim`, plus 3 partial `last_oauth_claim_id` indexes (`connections`, `accounts`, `connection_accounts`). |
| **Step 7** | **Deterministic `F1`–`F4` SQL Backfill** (`B.0.4:423-702`) | • `F1`: Scrub `oauth_connection_id = NULL` on disconnected/broker/cross-org `cloudflare_accounts` before materializing junction.<br>• `F2`–`F4`: Project Track B scope provenance conservatively: `connection_origin = 'broker'` is **untouched** (keeps `'full'|'partial'|'unknown_omitted'` with `scope_response_provenance = 'unknown'`, `scope_confirmed_by_provider = 0`); direct legacy `'full'`/`'partial'`/`'unknown_omitted'`/`NULL`/malformed JSON becomes `'unknown_unconfirmed'` (`'unknown'`, `0`, `1`). |
| **Step 8** | **Deterministic `F5` Junction Materialization** (`B.0.2:1047`) | Insert primary `cloudflare_oauth_connection_accounts` rows (`is_primary_for_account = 1`) for remaining valid direct OAuth accounts linked to active (`NOT IN ('disconnected','revoked')`) connections, while **still** keeping `Step 9.4` triggers uninstalled until after Step 8 finishes. |
| **Step 9** | **Install All 17 Triggers** (`B.0.2` `9.1`–`9.5` + `B.0.6`–`B.0.8`) | Installed in exact dependency order **after** historical backfills (so triggers never reject legacy migration rows):<br>• `9.1` (x2): `trg_cf_accounts_clear_oauth_targets_delete`, `trg_cf_oauth_conn_clear_targets_and_ptr_delete` (`ON DELETE NO ACTION` cleanup)<br>• `9.2` (x2): `trg_cf_oauth_conn_accts_validate_insert`, `trg_cf_oauth_conn_accts_validate_update`<br>• `9.3` (x3): `trg_cf_oauth_conn_accts_sync_primary_insert`, `trg_cf_oauth_conn_accts_sync_primary_update`, `trg_cf_oauth_conn_accts_sync_primary_delete` (with `EXISTS` guard preserving `DELETE FROM users`)<br>• `9.4` (x2): `trg_cf_accounts_oauth_ptr_insert`, `trg_cf_accounts_oauth_ptr_update` (blocks out-of-band direct writes to `cloudflare_accounts.oauth_connection_id`)<br>• `9.5` (x2): `trg_oauth_states_validate_update`, `trg_cf_oauth_pending_validate_update` (immutability of `organization_id`/`user_id`)<br>• `B.0.8` Quarantine (x2): `trg_cf_oauth_pending_quarantine_guard`, `trg_broker_oauth_pending_quarantine_guard` (disjoint `'PENDING_PAYLOAD_INVALID'` vs `'PENDING_POST_CLAIM_PAYLOAD_INVALID'`/`'PENDING_DECRYPT_FAILED'`, blocks consumed/quarantined/expired/invalid reason)<br>• `B.0.8` Audit (x1): `trg_audit_logs_oauth_confirm_requires_claim` (binds `(pendingTable, pendingId, organization_id, actor_user_id = p.user_id, claimId)` + blocks duplicate `AUDIT_CONFIRM_DUPLICATE_FOR_CLAIM`)<br>• `B.0.6`+`B.0.8` Consume (x2): `trg_cf_oauth_pending_atomic_consume`, `trg_broker_oauth_pending_atomic_consume` (`WHEN OLD.consumed_at IS NULL`, verifies manifest, scrub, exact audit, installation/conn/accounts/links)<br>• `B.0.7`+`B.0.8` Verifier (x1): `trg_oauth_confirm_commit_verifier_insert` (`expected_mode IN ('consume','quarantine')`, blocks partial/audit-only writes; exits `RAISE(IGNORE)` on clean success or genuine `B6-a`/`B6-b` expired/stolen lease `0`-mutation exit). |
| **Step 10** | **Resumable TS Cursor Reconciler (`scripts/reconcile-oauth-0039.ts`)** (`GA-07`) | Runs via `RemoteD1HttpAdapter` (`--env=staging\|production`) **before** Step 9 upgraded Worker deploy: scans direct connections (`WHERE id > :cursor ORDER BY id ASC LIMIT 50`), restores missing `is_primary_for_account = 0` junction links from `authorized_account_ids_json` (read-only!), recalculates `granted_features_json`, writes deduped `oauth_reconciliation_issues`, and updates `oauth_reconciliation_runs.last_processed_connection_id`. |
| **Step 11** | **Read-Only Post-Migration Verification Gate** (`GA-07`, `GA-10`) | Asserts `0` dangling `oauth_connection_id` pointers, `0` invalid primary links, `0` `'running'|'failed'` reconciliations (`>= 1` `'completed'`), `0` rows in `oauth_confirm_commit_verifier`, `0` `_mig*`/`*_new` tables, local `PRAGMA foreign_key_check = 0` **AND `GA-10` remote SQL FK orphan checks**, and `verifyAllEncryptedSecrets()` `17/28` readiness. |

---

## 5. Dependency Graph & Implementation Order

```
  [Certified Pre-T0 Baseline]
               │
               ▼
  [T0-Core: CLAREOS_MAINTENANCE_MODE guards + /api/health 200 + defer/retry queues]
               │
               ├──► Freeze Immutable Pre-0039 T0 Build Artifact (REQUIRED_MIGRATIONS = 38)  [GA-09]
               │
               ▼
  [T1-DDL: migrations/0039_*.sql (Steps 1–9, 17 Triggers) + d1-bootstrap.ts (#39)]
               │
       ┌───────┼──────────────────────────────┐
       ▼       ▼                              ▼
  [T3-Helpers] [T4-Encryption & Cleanup]  [T1-Remote]
  cloudflare-  encryption-inventory.ts    RemoteD1HttpAdapter
  api timeouts encryption-rotation.ts     oauth-reconciliation.ts
  scope-resp   auth-cleanup.ts            reconcile-oauth-0039.ts
  security.ts  (17/28 + claim deferral)   deploy.ts GA-07/GA-10 gates
       │       │                              │
       ▼       │                              │
  [T3-Leases]  │                              │
  credentials  │                              │
  3-branch CAS │                              │
       │       │                              │
       ▼       ▼                              │
  [T2-Atomic: oauth-pending-claims.ts + accounts.ts + broker.ts + cloudflare-integrations.ts + broker-installation.ts]
               │                              │
               └──────────────┬───────────────┘
                              ▼
  [T5-Testing: 34 B.0.6/0.7 + 24 B.0.8 + B.0.4/B.0.2/T0 + 67 Existing Regressions]
                              │
                              ▼
                 [Gate B1 Local Certification]
            ┌─────────────────┴─────────────────┐
            ▼                                   ▼
  [Gate B2 Staging Execution]          [Optional T7 UI Alignment]
            │                          [Separate PR T8 Turnstile]
            ▼
  [Gate C Production Cutover]
```

**Strict Ordering Rules:**
1. **`T0` Pre-`0039` Snapshot Before `T1`:** Never bump `REQUIRED_MIGRATIONS` from `38` to `39` until `T0` builds and passes its `38`-migration artifact snapshot (`GA-09`).
2. **Atomic Boundaries Inside `T2` & `T3`:** Because Step 9 Trigger `9.4` blocks direct `cloudflare_accounts.oauth_connection_id` writes and Triggers `trg_audit_logs_*` / `trg_*_atomic_consume` enforce in-batch manifest & claim binding, `T1` (`0039`) + `T2` + `T3` must all pass together before running application tests or deploying to staging/prod (`Gate B1` requires the unified tree).

---

## 6. Security Invariants

1. **Tenant & Actor Isolation:**
   - Composite FKs `(organization_id, target_connection_id)` / `(organization_id, target_account_id)` / `(organization_id, connection_id)` / `(organization_id, cloudflare_account_id)` forbid cross-org linking at the D1 layer.
   - `trg_oauth_states_validate_update` & `trg_cf_oauth_pending_validate_update` reject mutation of `organization_id` or `user_id`.
   - `trg_audit_logs_oauth_confirm_requires_claim` enforces `p.organization_id = NEW.organization_id AND p.user_id = NEW.actor_user_id` (`B08-01` Option A+B).
   - Direct `GET /api/accounts/:id/connections` and `POST /api/accounts/:id/select-connection` enforce `requirePermission('accounts.write')` + admin role + `organization_id` scoping (`TC-RBAC-01`).
2. **Fail-Closed Controls:**
   - `CLAREOS_MAINTENANCE_MODE = "true"` rejects all non-health API/proxy requests (`503`) and pauses cron/queue mutations without dropping queued jobs.
   - Missing/ambiguous `scopeMetadata` or malformed scope JSON fails closed to `'unknown_unconfirmed'` (`scopeConfirmedByProvider = false`, `needsUserAttention = true`) for direct OAuth, and broker rows stay isolated (`connection_origin = 'broker'`, `'unknown_omitted'|'full'|'partial'`, `'unknown'`).
   - Direct implicit same-`subject_id` overwrite (`cloudflare-integrations.ts:1676-1687`) is removed; reauth/scope-upgrade requires explicit `targetConnectionId` ownership.
   - `retireLegacyD1AutoKey()` fails closed unless primary-key-only verification achieves `verifiedTables === 17 && verifiedPairs === 28 && deferredActiveClaims === 0 && failedRecords.length === 0 && tableErrors.length === 0`.
   - `listRowsStrict()` never swallows SQLite/D1 errors during encryption scans.
3. **Token, Audit & Evidence Hygiene:**
   - Terminal `[CONSUMED]` and `[QUARANTINED]` writes scrub `access_token_iv = ''`, `encrypted_refresh_token = NULL`, `refresh_token_iv = NULL`, `accounts_json = '[]'`, and `claim_id = NULL` inside the atomic batch.
   - `audit_logs.details_json` carries only non-secret `{ pendingTable, pendingId, claimId, commitEventId }`, checked against `SENSITIVE_AUDIT_KEY_RE`.
   - `oauth_reconciliation_issues.raw_evidence_json` passes strictly through the 8-key `buildQuarantineEvidenceJson()` allowlist (`0` tokens/ciphertexts/IVs/hashes).
   - Step 10 remote D1 queries never select or log token ciphertexts or IVs.
4. **DB-Enforced Transaction, Quarantine & Audit Guards:**
   - Because `DB.batch()` does not roll back on `changes === 0` (`src/runtime/d1-sqlite.ts:192-215`), all **17** triggers + shared batch builders (`buildDirectConfirmBatch`, `buildBrokerConfirmBatch`, `buildPendingQuarantineBatch`) close silent `0`-row partial writes, audit-only orphans (`Scenario B1`), cross-record/user/org claim borrowing (`B08-01`), and invalid quarantine state transitions (`B08-02`).
5. **Distributed Lease Fencing:**
   - Pending confirmation (`30s` TTL, `<8s` synchronous checkpoint renewal) and OAuth token refresh (`45s` TTL, `<15s` synchronous checkpoint renewal, `10s` wait max) bind every write to `claim_id = :claimId` / `refresh_lock_id = :lockId` and unexpired timestamps.
   - Genuine expired/stolen lease contention exits verifier with `RAISE(IGNORE)` and returns `409 OAUTH_CONFIRM_LEASE_LOST` (`0` DB mutations, no false `500`).

---

## 7. Test Traceability Matrix

### 7.1 Acceptance & Baseline Test Coverage (`0/58` + `B.0.4`/`B.0.2`/`T0` `[PROPOSED_NOT_IMPLEMENTED]`)

| Group | Test IDs | Count | Target Proposed File | Environment Partition (`Gate B1` vs `Gate B2`) | Status |
| :--- | :--- | :-: | :--- | :--- | :--- |
| **Maintenance & Deploy Tooling (`T0` / `GA`)** | `TC-MNT-01..04` (`fetch` 503 + `/api/health` 200, `scheduled` skip, `queue` `defer` vs CF `retry` non-DLQ, `deploy.ts` pre-migrate maintenance check + `GA-07`/`GA-10` remote SQL FK checks) | `4+` | `tests/phase1fb-maintenance-mode.test.ts` | **`Gate B1` Local Vitest** (+ `RemoteD1HttpAdapter` unit mocks); **`Gate B2`** smoke on `clareos-staging` | `[PROPOSED_NOT_IMPLEMENTED]` |
| **Transaction Integrity (`B.0.6` / `B.0.7`)** | `TC-A-01..10` (`0`-row account/conn/link/audit/consume/truncated batch aborts, `B6-a`/`B6-b` `RAISE(IGNORE)` `409`, broker multi-acct rollback, direct->broker conversion, mid-probe installation revocation) | `10` | `tests/phase1fb-pending-transactions.test.ts` | **`Gate B1` Local SQLite + Vitest**; `TC-A-07` also benchmarked on **`Gate B2` Staging D1** | `0/10 [PROPOSED_NOT_IMPLEMENTED]` |
| **Quarantine & Cleanup Races (`B.0.6` / `B.0.7`)** | `TC-B-01..09` (`GET` vs live `CLAIMED`, concurrent unclaimed quarantine race, stale-cache `409`, decrypt failure race, stalled decrypt lease expiry Cases 1–4, recoverable `409` lease release, expired `404` non-quarantine, cleanup `CLAIMED` skip & `7d` retention) | `9` | `tests/phase1fb-quarantine-races.test.ts` | **`Gate B1` Local SQLite + Vitest**; `TC-B-01` also exercised on **`Gate B2` Staging D1** | `0/9 [PROPOSED_NOT_IMPLEMENTED]` |
| **Encryption Inventory & Rotation (`B.0.6` / `B.0.7`)** | `TC-ENC-01..15` (`17/28` `0001`–`0039` drift parity, full `v1->v2` rotation & retirement, empty/nullable/sentinel normalization, `v1`-remaining block, `listRowsStrict` SQL error block, half-null, missing-required, unpaired sentinel, active `CLAIMED` deferral, orphan expired claim rotation, turnstile PK, `0037` trigger, git dual-pair atomic update, `>= 15m` KV drain) | `15` | `tests/phase1fb-encryption-inventory.test.ts` | **`Gate B1` Local SQLite + Vitest**; `TC-ENC-02` Stage 7 drill on **`Gate B2` Staging D1** | `0/15 [PROPOSED_NOT_IMPLEMENTED]` |
| **Audit Exact Claim Binding (`B.0.8`)** | `A01`–`A12` (same-org idle pending borrow, wrong claim, wrong pending, cross-org, wrong/null `actor_user_id`, expired claim, replaced claim, broker->direct cross-flow, direct->broker cross-flow, valid `A10a` + duplicate `A10b` + audit-only `A10c`, `A11` `selectAccounts=0`, `A12` failure logs) | `12` | `tests/phase1fb-audit-claim-binding.test.ts` | **`Gate B1` Local SQLite + Vitest** | `0/12 [PROPOSED_NOT_IMPLEMENTED]` |
| **Quarantine Trigger Guards (`B.0.8`)** | `B01`–`B12` (pre-claim invalid payload + live-claim block, post-claim invalid payload, post-claim decrypt fail, expired claim reject, replaced claim reject, expired record reject, already-consumed reject, already-quarantined reject, invalid reason reject, direct `'unknown_unconfirmed'`, broker `'unknown_omitted'`, replacement `claimB2` safety) | `12` | `tests/phase1fb-quarantine-guards.test.ts` | **`Gate B1` Local SQLite + Vitest** | `0/12 [PROPOSED_NOT_IMPLEMENTED]` |
| **Refresh Leases & Timeouts (`B.0.4`)** | `TC-LCK-01..06` (3-branch CAS contention `10s` wait/`409`, `45s`/`15s` Checkpoint A/B, stale holder abort, Branch 2 promotion fence, Branch 3 broker concurrency, `12s`/`5s`/`8s`/`6s` timeouts + `0` retries + Class A/B/C ciphertext preservation) | `6` | `tests/phase1fb-refresh-leases.test.ts` | **`Gate B1` Local Vitest** (`vi.useFakeTimers()`); **`Gate B2` Staging** concurrency trace | `[PROPOSED_NOT_IMPLEMENTED]` |
| **Scope Provenance (`B.0.4`)** | `TC-PRV-01..02` (10 scope cases direct vs broker isolation, malformed/empty JSON fail-closed, `full`+`missing>0` downgrade, 0-acct `'unknown_unconfirmed'`, zero connection upgrades) | `2+` | `tests/phase1fb-scope-provenance.test.ts` | **`Gate B1` Local Vitest** | `[PROPOSED_NOT_IMPLEMENTED]` |
| **Migration `0039` & Reconciler (`B.0.2`/`B.0.4`/`GA-07`)** | `TC-MIG-01..02`, `TC-MIG-03A`, `TC-MIG-03B` (`REQUIRED_MIGRATIONS=39`, safety lint `[]`, indexes preserved, `_wm_migrations` skip/drift, dirty Step 3/4 rebuild, Step 10 crash/resume `LIMIT 50` & `Run 2 === Run 3`, Step 11 + `GA-10` SQL FK parity) | `4+` | `tests/phase1fb-migration-0039.test.ts` | **`Gate B1` Local SQLite + Vitest**; Step 10/11 dry-run & live run in **`Gate B2` Staging** | `[PROPOSED_NOT_IMPLEMENTED]` |
| **Isolation, Junction & RBAC (`B.0.2`/`B.0.4`)** | `TC-ISO-01..02`, `TC-PRI-01..04`, `TC-RBAC-01`, `TC-CLN-01` (cross-org FKs, delete cleanup, Trigger `9.4` direct pointer block, `DELETE FROM users` cascade, sibling `DELETE /api/accounts/:id`, admin-only `select-connection`, bounded `500`-row `auth-cleanup`) | `8+` | `tests/phase1fb-junction-isolation-rbac.test.ts` | **`Gate B1` Local SQLite + Vitest** | `[PROPOSED_NOT_IMPLEMENTED]` |

### 7.2 Mandatory Existing Regression Suites (`[EXISTING]` — Zero Executed in This Pass)

Repository contains **67** Vitest files (`tests/`: `56` `.test.ts` + `10` `.test.tsx`; `src/worker/security-autokey.test.ts`: `2` tests). Every `Gate B1` run must execute `npm run test` with **0 failures**, paying specific regression verification to:

| Regression Domain | Exact Existing Test File(s) & Current Test Counts (`[EXISTING]`) | Critical Invariants Protected |
| :--- | :--- | :--- |
| **Redirect URI & OAuth Origin Validation** | `tests/oauth-redirect.test.ts` (`8`), `tests/oauth-redirect-ui.test.tsx` (`3`), `tests/security-hardening.test.ts` (`35`) | Dynamic origin resolution, `AUTH_*_REDIRECT_URI` / `CLOUDFLARE_OAUTH_REDIRECT_URI` overrides, `ALLOWED_CORS_ORIGINS` & `APP_URL`, `400` untrusted `redirectUri`, popup origin check. |
| **Cloudflare OAuth, PKCE, Permissions & Pending** | `tests/cloudflare-oauth-permissions.test.ts` (`31`), `tests/cloudflare-oauth-pkce.test.ts` (`10`), `tests/cloudflare-oauth-and-sdk.test.ts` (`5`) | PKCE S256, 384-scope catalog, `selectAccounts=0` (`A11`), `409 OAUTH_DOWNGRADE_BLOCKED` retryability, sequential replay `404`, sibling sync, disconnect/revoke, API-token ownership clear. |
| **Broker Hardening & Integration** | `tests/cbiv-broker-hardening.test.ts` (`12`), `tests/broker-integration.test.ts` (`5`) | Signed S2S broker calls, `refresh_lock_*` column parity, `targetAccountId` mismatch `409 CLOUDFLARE_ACCOUNT_MISMATCH`, revoked installation blocking. |
| **Encryption & Remediation** | `tests/f01-encryption.test.ts` (`6`), `tests/p0-p1-remediation.test.ts` (`8`), `tests/p2-persistence-recovery.test.ts` (`5`), `tests/p3-1-remediation.test.ts` (`8`), `src/worker/security-autokey.test.ts` (`2`) | AES-GCM v1/v2 rotation, `[CONSUMED]` verifier, `retireLegacyD1AutoKey()`, strict production `ENCRYPTION_KEY`, persistence recovery. |
| **D1 Migrations, Bootstrap & Deploy Hardening** | `tests/production-deploy-hardening.test.ts` (`32`), `tests/d1-migration-enforcement.test.ts` (`6`), `tests/d1-schema-readiness-and-registration.test.ts` (`3`), `tests/deployment-reliability-and-auth.test.ts` (`7`) | `REQUIRED_MIGRATIONS` parity, `inspectMigrationSqlSafety()`, `_wm_migrations` enforcement, `wrangler.toml` `keep_vars` & `DISABLE_RUNTIME_MIGRATIONS = "true"`, deploy locks & `/api/health`. |
| **Auth, RBAC, Accounts & Remaining Platform** | `tests/auth-and-security.test.ts` (`9`), `tests/accounts-and-projects.test.ts` (`4`), `tests/platform-auth-and-turnstile.test.ts` (`6`), plus remaining `41` feature/UI test files (`npm run test` full sweep) | Session/CSRF, MFA/passkeys, multi-org isolation, role hierarchy, Worker proxy, Sites/Apps, catalog & guided installations. |

---

## 8. Deployment & Rollback Sequence (`Strategy B` Controlled Maintenance Transition)

Because `Gate B2` (Staging: `clareos-staging` / `clareos-db-staging`) and `Gate C` (Production: `clareos` / `clareos-db`) both apply a destructive-rebuild DDL (`oauth_states`, `cloudflare_oauth_pending`) alongside additive trigger/pointer constraints, both environments follow the identical non-circular 11-step **Strategy B** runbook fixed in `GA-06`–`GA-10`:

| Step | Action | Exact Command / Operational Mechanism (`[PROPOSED]`) | Success Criteria & Verification | Rollback Action on Failure |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Pre-Flight Check** | Confirm target env (`staging` or `production`), `CLOUDFLARE_API_TOKEN`, `ENCRYPTION_KEY`, and `ENCRYPTION_KEY_PREVIOUS` (if rotating). Confirm target DB UUID isolation. | `validateEnvironmentIsolation` passes cleanly. | Abort immediately before any remote write. |
| **2** | **Deploy Pre-`0039` `T0` Worker** (`GA-06`, `GA-09`) | Deploy verified **`T0` (`38`-migration)** archive (`REQUIRED_MIGRATIONS = 38`, `CLAREOS_MAINTENANCE_MODE = "false"`) via `scripts/deploy.ts --mode=upgrade --skip-migrate`. | `/api/health` returns `200` (`migrations: 38/38`, `maintenance: false`). | Re-deploy previous known-good Worker bundle (`wrangler rollback` / prior dist). |
| **3** | **Enable Maintenance Mode** | Set `CLAREOS_MAINTENANCE_MODE = "true"` (`wrangler secret put` / `--var` on target env). | `/api/health` returns `200` (`maintenance: true`); non-health `/api/*` returns `503 MAINTENANCE_MODE_ACTIVE`; cron/queue skips logged. | Set `CLAREOS_MAINTENANCE_MODE = "false"` cleanly (`0` schema changes yet). |
| **4** | **Lease Drain Window (`>= 45s`)** | Wait `>= 45s`–`60s` so all in-flight `30s` pending claims and `45s` refresh leases settle cleanly under paused ingress/crons. | Zero active HTTP requests; `queue` consumer defers/retries safely without DLQ loss. | Can lift maintenance immediately if aborted here. |
| **5** | **D1 Backup Snapshot & Time Travel Anchor** | `wrangler d1 export <db-name> --env <env> --remote --output <backup.sql>`; verify non-empty SQL & record `sha256sum` + Cloudflare Time Travel bookmark timestamp. | Backup file exists, valid SQL, checksum recorded. | Abort migration if export fails or checksum invalid. |
| **6** | **Apply Migration `0039` DDL** (`Steps 1–9`) | `npx tsx scripts/deploy.ts --env=<env> --mode=migrate` (enforcing pre-migrate maintenance check). | `_wm_migrations` & `d1_migrations` record `0039` `applied`; `0` errors. | Transaction rolls back on SQL error; if post-commit corruption suspected, restore Step 5 D1 backup / Time Travel. |
| **7** | **Run Remote Step 10 Reconciler** (`GA-07`) | `npx tsx scripts/reconcile-oauth-0039.ts --env=<env>` (uses `RemoteD1HttpAdapter`, `LIMIT 50` cursor loop; use `--resume` if interrupted). | `oauth_reconciliation_runs.status = 'completed'`; `0` `'running'|'failed'` runs; receipt saved in `/tmp`. | Inspect `oauth_reconciliation_runs`, fix cause, re-run `--resume`; restore Step 5 D1 backup if irreversible. |
| **8** | **Run Step 11 Invariant Gate** (`GA-07`, `GA-10`) | Executed automatically at end of `reconcile-oauth-0039.ts` and enforced in `deploy.ts` pre-upgrade: `0` dangling pointers, `0` invalid primary links, `0` `oauth_confirm_commit_verifier` rows, `0` `_mig*`/`*_new` leftovers, **explicit `GA-10` SQL FK orphan checks `= 0`**, read-only `17/28` encryption scan clean. | All Step 11 assertions `PASS`. | Hold Step 9 Worker deploy blocked; repair forward via SQL/reconciler or restore Step 5 D1 backup. |
| **9** | **Deploy Upgraded `T0`–`T5` Worker (`39`-Migration)** | `npx tsx scripts/deploy.ts --env=<env> --mode=upgrade --skip-migrate` from `Gate B1`-certified tree (`CLAREOS_MAINTENANCE_MODE` remains `"true"`!). | `deploy.ts` confirms Step 11 gate passed; Worker deploys; `/api/health` (`GA-09`) returns `200` (`39/39`, `maintenance: true`). | Re-deploy `T0` or fix forward while maintenance mode stays `"true"`; restore Step 5 D1 backup if rolling back past `0039`. |
| **10** | **Live Verification Under Maintenance / Canary -> Lift Maintenance** | Disable `CLAREOS_MAINTENANCE_MODE = "false"` once ready; run staging smoke & concurrency (`TC-A-07`, `TC-B-01`, `TC-LCK-*`, direct/broker OAuth & redirect URI smoke) and encryption `28/28` drill (Stage 7 staging). | Live HTTP `200`/`201`/`409`/`422` flows clean; `0` `500 ATOMIC_COMMIT_*` or trigger faults; `0` rows in verifier. | Re-enable `CLAREOS_MAINTENANCE_MODE = "true"` immediately on anomaly to triage cleanly without data corruption. |
| **11** | **KV Drain (`>= 15m`) & Key Retirement Gate** | Retain `ENCRYPTION_KEY_PREVIOUS` for `>= 15 minutes` after rotation (`mfa_pending` `600s` + `oauth_exchange` `120s`), then verify primary-only `17/28` + `deferredActiveClaims === 0` before calling `retireLegacyD1AutoKey()`. | `retireLegacyD1AutoKey()` passes `28/28` & `0` deferred claims. | Never delete `ENCRYPTION_KEY_PREVIOUS` or `_wm_system_secrets` while any pair fails verification. |

---

## 9. Risks and Unresolved Decisions

1. **Migration `0039` Filename Convention:** Ensure exact canonical slug (`migrations/0039_oauth_connection_lifecycle_hardening.sql`) matches across `migrations/`, `src/worker/d1-bootstrap.ts` (`REQUIRED_MIGRATIONS`), and test assertions (`TC-MIG-01`).
2. **`T7` Frontend UI Alignment Scheduling:** `CloudflareOAuthPanel.tsx` and `AccountsView.tsx` currently omit `scopeResponseProvenance`, `scopeConfirmedByProvider`, `needsUserAttention`, quarantine `409`/`422` UX, sibling list, and `POST /api/accounts/:id/select-connection` UI (`T7`). Confirm whether `T7` ships concurrently after `Gate B1` backend completion or in an immediate follow-on sprint before user-facing rollout.
3. **`T8` Isolated Turnstile Bug (`src/worker/services/sites-apps-service.ts:1684`):** Confirmed pre-existing query `SELECT enabled, site_key, encrypted_secret FROM cloudflare_turnstile_configs` against column `encrypted_secret_key`. Keep strictly isolated in a separate PR outside `0039`.
4. **Remote D1 Trigger & `json_each` Latency (`[UNVERIFIED]`):** Trigger `trg_*_atomic_consume` expands `commit_manifest_json` via SQLite `json_each()`. Latency and Worker CPU/D1 limits for large enterprise OAuth grants (e.g., 50–100+ selected accounts inside one `DB.batch()`) are unverified remotely and **must** be benchmarked on `clareos-db-staging` in `Gate B2`.
5. **Remote D1 REST `/query` Non-Interactive Batching:** Over HTTP `/query`, multiple separate REST calls do not share an interactive transaction (`GA-07`). Step 10 reconciler (`oauth-reconciliation.ts`) must therefore keep each cursor batch (`LIMIT 50`) deterministic and idempotent (`UNIQUE` + `WHERE NOT EXISTS` + `ON CONFLICT DO NOTHING`) and advance `last_processed_connection_id` only after batch success.
6. **Queue Maintenance Deferral Parity:** `LocalQueue` (`src/runtime/queue-local.ts:293-331`) distinguishes `controls.defer()` (no attempt increment) from `controls.retry()` (dead-letters after `3` attempts), whereas Cloudflare Queues uses `msg.retry({ delaySeconds })`. Ensure queue handler checks runtime capability cleanly and document Cloudflare queue `max_retries` tolerance for planned maintenance durations.
7. **`/api/health` Maintenance Payload Choice (`GA-09`):** Recommended design returns HTTP `200` `{ ok: true, status: 'healthy', database: 'ready', maintenance: true }` (requiring zero breaking changes to `scripts/deployment/health-check.ts:50` while still surfacing maintenance state). If external monitoring expects `status: 'maintenance'`, `validateLiveHealthPayload()` in `health-check.ts:50` must be updated atomically inside `T0`.
8. **Cross-System No-2PC Upstream Refresh Loss (`B.0.4:116`):** Accepted permanent boundary: Cloudflare does not support 2PC on OAuth refresh token rotation; `refreshOAuthTokenWithLease()` preserves prior ciphertexts on network/timeout ambiguity so subsequent attempts fail cleanly to `'expired'` for user reauth.
9. **Absent `.git` Repository (`/app/applet`):** Workspace lacks `.git`; rely strictly on `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/` and per-task archives/diffs for local rollback until external VCS sync.

---

## 10. Separate Approval Gates & Explicit Unverified Scope

### 10.1 Explicit Four-Gate Governance Model (`GA-06` Non-Circular Separation)

1. **`Gate A / A.1` — Design & Baseline Capture (`[COMPLETED FOR DESIGN/BASELINE]`):**
   - `B.0.4`–`B.0.8` reconciled, `GA-01`–`GA-10` bound, and Pre-`T0` workspace snapshot certified at `/tmp/clareos-baselines/phase1fb-pre-t0-20261214T164721Z/`.
   - Authorization to proceed from this specification into `T0`–`T5` local implementation remains gated on user sign-off to start coding (`Gate B1` track).
2. **`Gate B1` — Local Implementation Acceptance (`[PENDING IMPLEMENTATION]`):**
   - **Entry:** User approves `T0`–`T5` implementation (and confirms `T7`/`T8` scheduling).
   - **Exit Criteria (Mandatory Before Any Staging Mutation):**
     - `T0` pre-`0039` (`38`-migration) artifact built, verified, and archived prior to `T1`.
     - `migrations/0039_*.sql`, `d1-bootstrap.ts` (#39), `T2`–`T4` services/routes, `reconcile-oauth-0039.ts`, `deploy.ts` Step 11 checks, and all `58 + 20+` new Vitest tests implemented.
     - `inspectMigrationSqlSafety()` = `[]`; `npm run lint` (`tsc --noEmit`) = `0`; `npm run validate:wrangler` = `0`; `npm run migrations:check` = `0`; `npm run test` (**all new Phase 1F-B + all 67 existing regression suites**) = `0` failures; `npm run build` = `0`; local `verifyAllEncryptedSecrets()` = `17/28`, `deferredActiveClaims = 0`, `ok = true`.
     - Zero staging or production D1/KV/R2/Worker changes performed.
3. **`Gate B2` — Remote D1 Staging Validation (`[BLOCKED BEHIND GATE B1]`):**
   - **Entry:** Certified `Gate B1` evidence + staging operator secrets checklist + explicit user sign-off.
   - **Execution Sequence (Non-Circular):** Starts **by deploying `T0` (`38`-migration build)** to `clareos-staging` → enable `CLAREOS_MAINTENANCE_MODE = "true"` → `45s` drain → backup `clareos-db-staging` → `--mode=migrate` (`0039`) → `reconcile-oauth-0039.ts --env=staging` (Step 10 + Step 11 incl. `GA-10`) → `--mode=upgrade --skip-migrate` (`T0`–`T5` `39`-migration build) → staging smoke, `TC-A-07`/`TC-B-01`/`TC-LCK-*` trigger latency checks, Stage 7 `17/28` rotation + `retireLegacyD1AutoKey()` drill → disable maintenance mode.
4. **`Gate C` — Production Cutover (`[BLOCKED BEHIND GATE B2]`):**
   - **Entry:** Complete `Gate B2` staging evidence + green CI Stage A (`deploy.yml`) + approved maintenance window + verified `ENCRYPTION_KEY`/`ENCRYPTION_KEY_PREVIOUS` `>= 15m` plan + explicit user sign-off.
   - **Execution Sequence (Non-Circular):** Starts **by deploying `T0` (`38`-migration build)** to `clareos` → enable `CLAREOS_MAINTENANCE_MODE = "true"` → `45s` drain → backup `clareos-db` + Time Travel note → `--mode=migrate` (`0039`) → `reconcile-oauth-0039.ts --env=production` (Step 10 + Step 11) → `--mode=upgrade --skip-migrate` (`T0`–`T5` `39`-migration build) → post-deploy health/Step 11/encryption checks → lift maintenance mode (`>= 15m` KV drain before key retirement).

### 10.2 What Remains Strictly Unverified in This Pass (`[UNVERIFIED]`)

- **No source files, migrations, scripts, or tests were written or modified** (`0/5` `T0`–`T5` implementations exist in code today; `migrations/` still contains only `0001`–`0038`).
- **Zero tests have been executed** (`0/34` `B.0.6`/`B.0.7` acceptance tests, `0/24` `B.0.8` security tests, `0` `T0`/`B.0.4`/`B.0.2` tests, and `0` runs of the `67` existing Vitest regression suites in this pass).
- **No TypeScript typecheck (`tsc --noEmit`), build (`npm run build`), `validate:wrangler`, or `migrations:check` was run** during this planning pass.
- **No live Cloudflare Worker or remote D1 / KV behavior was tested:** `RemoteD1HttpAdapter` latency, `json_each(commit_manifest_json)` CPU impact on high-account-count `DB.batch()` commits, `GA-10` SQL FK orphan checks against `clareos-db-staging`, queue deferral behavior on Cloudflare Queues, and live OAuth/broker round-trips remain unverified until `Gate B2`.
- **External `ClareOS/auth` and `ClareOS/api` repositories** were not accessed and remain outside local verification scope.
